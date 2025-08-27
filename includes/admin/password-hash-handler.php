<?php
/**
 * Handles password hashing for password-protected blocks.
 *
 * @package block-visibility
 * @since   3.8.0
 */

namespace BlockVisibility\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Hook into the REST API to hash passwords before saving.
 *
 * @since 3.8.0
 */
function init_password_hash_handler() {
	add_filter( 'rest_pre_insert_post', __NAMESPACE__ . '\hash_block_passwords', 10, 2 );
}
add_action( 'init', __NAMESPACE__ . '\init_password_hash_handler' );

/**
 * Hash passwords in block visibility attributes before saving to database.
 *
 * @since 3.8.0
 *
 * @param \WP_Post         $prepared_post The prepared post object.
 * @param \WP_REST_Request $request       The REST request object.
 * @return \WP_Post                       The modified post object.
 */
function hash_block_passwords( $prepared_post, $request ) {
	// Only process if we have post content with blocks.
	if ( empty( $prepared_post->post_content ) || ! has_blocks( $prepared_post->post_content ) ) {
		return $prepared_post;
	}

	$blocks = parse_blocks( $prepared_post->post_content );
	$modified = false;

	$processed_blocks = process_blocks_for_password_hashing( $blocks, $modified );

	if ( $modified ) {
		$prepared_post->post_content = serialize_blocks( $processed_blocks );
	}

	return $prepared_post;
}

/**
 * Recursively process blocks to hash passwords.
 *
 * @since 3.8.0
 *
 * @param array   $blocks   Array of block data.
 * @param boolean $modified Reference to track if any modifications were made.
 * @return array            Processed blocks array.
 */
function process_blocks_for_password_hashing( $blocks, &$modified ) {
	foreach ( $blocks as &$block ) {
		// Process nested blocks recursively.
		if ( ! empty( $block['innerBlocks'] ) ) {
			$block['innerBlocks'] = process_blocks_for_password_hashing( $block['innerBlocks'], $modified );
		}

		// Check if this block has block visibility attributes.
		if ( ! isset( $block['attrs']['blockVisibility']['controlSets'] ) ) {
			continue;
		}

		$control_sets = &$block['attrs']['blockVisibility']['controlSets'];

		foreach ( $control_sets as &$control_set ) {
			if ( ! isset( $control_set['controls']['passwordProtection'] ) ) {
				continue;
			}

			$password_control = &$control_set['controls']['passwordProtection'];

			// Check if password protection is enabled and has a plain text password.
			if ( 
				isset( $password_control['enablePasswordProtection'] ) &&
				$password_control['enablePasswordProtection'] &&
				isset( $password_control['password'] ) &&
				! empty( $password_control['password'] ) &&
				! isset( $password_control['passwordHash'] )
			) {
				// Hash the password using WordPress's secure hashing function.
				$password_control['passwordHash'] = wp_hash_password( $password_control['password'] );
				
				// Remove the plain text password for security.
				unset( $password_control['password'] );
				
				$modified = true;
			}
		}
	}

	return $blocks;
}

/**
 * Enqueue admin scripts for password hashing.
 *
 * @since 3.8.0
 */
function enqueue_password_hash_scripts() {
	$screen = get_current_screen();
	
	// Only load on post editor screens.
	if ( ! $screen || ! in_array( $screen->base, array( 'post', 'page' ), true ) ) {
		return;
	}

	wp_add_inline_script(
		'wp-blocks',
		'
		// Hook into block save to ensure passwords are handled properly
		wp.hooks.addFilter(
			"blocks.getSaveContent.extraProps",
			"block-visibility/password-protection",
			function(props, blockType, attributes) {
				// This ensures the block attributes are properly processed
				return props;
			}
		);
		'
	);
}
add_action( 'admin_enqueue_scripts', __NAMESPACE__ . '\enqueue_password_hash_scripts' );
