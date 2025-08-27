<?php
/**
 * Adds a filter to the visibility test for the Password Protection control.
 *
 * @package block-visibility
 * @since   3.8.0
 */

namespace BlockVisibility\Frontend\VisibilityTests;

defined( 'ABSPATH' ) || exit;

/**
 * Internal dependencies
 */
use function BlockVisibility\Utils\is_control_enabled;

/**
 * Run test to see if block visibility should be restricted by password protection.
 *
 * @since 3.8.0
 *
 * @param boolean $is_visible The current value of the visibility test.
 * @param array   $settings   The core plugin settings.
 * @param array   $controls   The control set controls.
 * @return boolean            Return true if the block should be visible, false if not.
 */
function password_protection_test( $is_visible, $settings, $controls ) {

	// The test is already false, so skip this test, the block should be hidden.
	if ( ! $is_visible ) {
		return $is_visible;
	}

	// If this functionality has been disabled, skip test.
	if ( ! is_control_enabled( $settings, 'password_protection' ) ) {
		return true;
	}

	$control_atts = isset( $controls['passwordProtection'] )
		? $controls['passwordProtection']
		: null;

	// There are no password protection settings, skip tests.
	if ( ! $control_atts ) {
		return true;
	}

	$enable_password_protection = isset( $control_atts['enablePasswordProtection'] )
		? $control_atts['enablePasswordProtection']
		: false;

	// Password protection is not enabled for this block.
	if ( ! $enable_password_protection ) {
		return true;
	}

	$password_hash = isset( $control_atts['passwordHash'] )
		? $control_atts['passwordHash']
		: '';

	// No password hash is set, show the block (fail open for safety).
	if ( empty( $password_hash ) ) {
		return true;
	}

	// Check if user has already authenticated for this block.
	$block_id = isset( $control_atts['blockId'] ) ? $control_atts['blockId'] : '';
	
	if ( is_password_authenticated( $block_id ) ) {
		return true;
	}

	// User hasn't authenticated, block should be hidden and replaced with password form.
	return false;
}
add_filter( 'block_visibility_control_set_is_block_visible', __NAMESPACE__ . '\password_protection_test', 10, 3 );

/**
 * Check if the user has already authenticated for a specific block.
 *
 * @since 3.8.0
 *
 * @param string $block_id The unique block identifier.
 * @return boolean         True if authenticated, false otherwise.
 */
function is_password_authenticated( $block_id ) {
	if ( empty( $block_id ) ) {
		return false;
	}

	// Check session for authentication.
	if ( ! session_id() ) {
		session_start();
	}

	$session_key = 'bv_password_auth_' . sanitize_key( $block_id );
	return isset( $_SESSION[ $session_key ] ) && $_SESSION[ $session_key ] === true;
}

/**
 * Handle password verification AJAX request.
 *
 * @since 3.8.0
 */
function handle_password_verification() {
	// Verify nonce for security.
	if ( ! wp_verify_nonce( $_POST['nonce'], 'bv_password_verification' ) ) {
		wp_die( 'Security check failed' );
	}

	$password = sanitize_text_field( $_POST['password'] );
	$password_hash = sanitize_text_field( $_POST['password_hash'] );
	$block_id = sanitize_text_field( $_POST['block_id'] );

	// Verify the password.
	if ( wp_check_password( $password, $password_hash ) ) {
		// Start session if not already started.
		if ( ! session_id() ) {
			session_start();
		}

		// Set session authentication.
		$session_key = 'bv_password_auth_' . sanitize_key( $block_id );
		$_SESSION[ $session_key ] = true;

		wp_send_json_success( array(
			'message' => __( 'Password correct. Reloading content...', 'block-visibility' ),
		) );
	} else {
		wp_send_json_error( array(
			'message' => __( 'Incorrect password. Please try again.', 'block-visibility' ),
		) );
	}
}
add_action( 'wp_ajax_bv_verify_password', __NAMESPACE__ . '\handle_password_verification' );
add_action( 'wp_ajax_nopriv_bv_verify_password', __NAMESPACE__ . '\handle_password_verification' );

/**
 * Replace block content with password form when password protection is active.
 *
 * @since 3.8.0
 *
 * @param string $block_content The block frontend output.
 * @param array  $block         The block info and attributes.
 * @return string               Return either the password form or original content.
 */
function replace_with_password_form( $block_content, $block ) {
	// Get the visibility settings.
	$attributes = $block['attrs']['blockVisibility'] ?? null;

	// Return early if the block does not have visibility settings.
	if ( ! $attributes ) {
		return $block_content;
	}

	// Get the plugin settings.
	$settings = get_option( 'block_visibility_settings' );

	// Check if password protection is enabled and configured.
	$control_sets = $attributes['controlSets'] ?? array();
	
	foreach ( $control_sets as $control_set ) {
		$controls = $control_set['controls'] ?? array();
		$password_control = $controls['passwordProtection'] ?? null;

		if ( ! $password_control ) {
			continue;
		}

		$enable_password_protection = $password_control['enablePasswordProtection'] ?? false;
		$password_hash = $password_control['passwordHash'] ?? '';
		$block_id = $password_control['blockId'] ?? '';
		$custom_message = $password_control['customMessage'] ?? '';

		if ( $enable_password_protection && ! empty( $password_hash ) && ! is_password_authenticated( $block_id ) ) {
			return generate_password_form( $password_hash, $block_id, $custom_message );
		}
	}

	return $block_content;
}
add_filter( 'render_block', __NAMESPACE__ . '\replace_with_password_form', 15, 2 );

/**
 * Generate the password form HTML.
 *
 * @since 3.8.0
 *
 * @param string $password_hash The hashed password.
 * @param string $block_id      The unique block identifier.
 * @param string $custom_message Optional custom message.
 * @return string               The password form HTML.
 */
function generate_password_form( $password_hash, $block_id, $custom_message = '' ) {
	$nonce = wp_create_nonce( 'bv_password_verification' );
	$ajax_url = admin_url( 'admin-ajax.php' );
	
	$default_message = __( 'This content is password protected. Please enter the password to view:', 'block-visibility' );
	$message = ! empty( $custom_message ) ? esc_html( $custom_message ) : $default_message;

	ob_start();
	?>
	<div class="bv-password-protection-form" data-block-id="<?php echo esc_attr( $block_id ); ?>">
		<div class="bv-password-message">
			<p><?php echo $message; ?></p>
		</div>
		<form class="bv-password-form" method="post">
			<div class="bv-password-input-group">
				<input 
					type="password" 
					name="password" 
					class="bv-password-input" 
					placeholder="<?php esc_attr_e( 'Enter password', 'block-visibility' ); ?>"
					required
				/>
				<button type="submit" class="bv-password-submit">
					<?php esc_html_e( 'Submit', 'block-visibility' ); ?>
				</button>
			</div>
			<div class="bv-password-feedback" style="display: none;"></div>
		</form>
	</div>

	<script type="text/javascript">
	(function() {
		const form = document.querySelector('.bv-password-protection-form[data-block-id="<?php echo esc_js( $block_id ); ?>"] .bv-password-form');
		const feedback = document.querySelector('.bv-password-protection-form[data-block-id="<?php echo esc_js( $block_id ); ?>"] .bv-password-feedback');
		const submitBtn = form.querySelector('.bv-password-submit');
		
		form.addEventListener('submit', function(e) {
			e.preventDefault();
			
			const password = form.querySelector('.bv-password-input').value;
			
			if (!password) {
				showFeedback('<?php esc_js_e( 'Please enter a password.', 'block-visibility' ); ?>', 'error');
				return;
			}
			
			submitBtn.disabled = true;
			submitBtn.textContent = '<?php esc_js_e( 'Verifying...', 'block-visibility' ); ?>';
			
			const formData = new FormData();
			formData.append('action', 'bv_verify_password');
			formData.append('password', password);
			formData.append('password_hash', '<?php echo esc_js( $password_hash ); ?>');
			formData.append('block_id', '<?php echo esc_js( $block_id ); ?>');
			formData.append('nonce', '<?php echo esc_js( $nonce ); ?>');
			
			fetch('<?php echo esc_url( $ajax_url ); ?>', {
				method: 'POST',
				body: formData
			})
			.then(response => response.json())
			.then(data => {
				if (data.success) {
					showFeedback(data.data.message, 'success');
					setTimeout(() => {
						location.reload();
					}, 1000);
				} else {
					showFeedback(data.data.message, 'error');
					submitBtn.disabled = false;
					submitBtn.textContent = '<?php esc_js_e( 'Submit', 'block-visibility' ); ?>';
					form.querySelector('.bv-password-input').value = '';
				}
			})
			.catch(error => {
				showFeedback('<?php esc_js_e( 'An error occurred. Please try again.', 'block-visibility' ); ?>', 'error');
				submitBtn.disabled = false;
				submitBtn.textContent = '<?php esc_js_e( 'Submit', 'block-visibility' ); ?>';
			});
		});
		
		function showFeedback(message, type) {
			feedback.textContent = message;
			feedback.className = 'bv-password-feedback bv-password-feedback--' + type;
			feedback.style.display = 'block';
		}
	})();
	</script>

	<style>
	.bv-password-protection-form {
		padding: 20px;
		border: 1px solid #ddd;
		border-radius: 4px;
		background: #f9f9f9;
		margin: 20px 0;
	}
	
	.bv-password-message p {
		margin: 0 0 15px 0;
		font-weight: 500;
	}
	
	.bv-password-input-group {
		display: flex;
		gap: 10px;
		margin-bottom: 10px;
	}
	
	.bv-password-input {
		flex: 1;
		padding: 8px 12px;
		border: 1px solid #ccc;
		border-radius: 4px;
		font-size: 14px;
	}
	
	.bv-password-submit {
		padding: 8px 16px;
		background: #0073aa;
		color: white;
		border: none;
		border-radius: 4px;
		cursor: pointer;
		font-size: 14px;
	}
	
	.bv-password-submit:hover {
		background: #005a87;
	}
	
	.bv-password-submit:disabled {
		background: #ccc;
		cursor: not-allowed;
	}
	
	.bv-password-feedback {
		padding: 8px;
		border-radius: 4px;
		font-size: 14px;
	}
	
	.bv-password-feedback--success {
		background: #d4edda;
		color: #155724;
		border: 1px solid #c3e6cb;
	}
	
	.bv-password-feedback--error {
		background: #f8d7da;
		color: #721c24;
		border: 1px solid #f5c6cb;
	}
	</style>
	<?php
	return ob_get_clean();
}
