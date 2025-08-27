/**
 * External dependencies
 */
import { assign } from 'lodash';

/**
 * WordPress dependencies
 */
import { __ } from '@wordpress/i18n';
import { 
	TextControl, 
	ToggleControl, 
	TextareaControl,
	Notice,
	Button
} from '@wordpress/components';
import { useState } from '@wordpress/element';
import { seen, unseen } from '@wordpress/icons';

/**
 * Internal dependencies
 */
import { InformationPopover } from './../../components';
import isControlSettingEnabled from '../../utils/is-control-setting-enabled';
import links from './../../utils/links';

/**
 * Add the Password Protection control
 *
 * @since 3.8.0
 * @param {Object} props All the props passed to this function
 */
export default function PasswordProtection( props ) {
	const {
		settings,
		variables,
		enabledControls,
		setControlAtts,
		controlSetAtts,
	} = props;

	const controlActive = enabledControls.some(
		( control ) =>
			control.settingSlug === 'password_protection' && control.isActive
	);

	if ( ! controlActive ) {
		return null;
	}

	const passwordProtection = controlSetAtts?.controls?.passwordProtection ?? {};
	const enablePasswordProtection = passwordProtection?.enablePasswordProtection ?? false;
	const password = passwordProtection?.password ?? '';
	const customMessage = passwordProtection?.customMessage ?? '';
	const blockId = passwordProtection?.blockId ?? generateBlockId();

	const settingsUrl = variables?.plugin_variables?.settings_url ?? '';
	const enableNotices = settings?.plugin_settings?.enable_editor_notices ?? true;

	const [showPassword, setShowPassword] = useState(false);
	const [passwordStrength, setPasswordStrength] = useState('');

	// Generate a unique block ID if one doesn't exist
	function generateBlockId() {
		return 'bv_' + Math.random().toString(36).substr(2, 9) + '_' + Date.now();
	}

	// Check password strength
	function checkPasswordStrength(pwd) {
		if (!pwd) return '';
		
		let strength = 0;
		if (pwd.length >= 8) strength++;
		if (pwd.match(/[a-z]/)) strength++;
		if (pwd.match(/[A-Z]/)) strength++;
		if (pwd.match(/[0-9]/)) strength++;
		if (pwd.match(/[^a-zA-Z0-9]/)) strength++;

		if (strength < 2) return 'weak';
		if (strength < 4) return 'medium';
		return 'strong';
	}

	// Handle password change
	const handlePasswordChange = (newPassword) => {
		const strength = checkPasswordStrength(newPassword);
		setPasswordStrength(strength);

		// For security, we'll hash the password server-side when the block is saved
		// For now, we store the plain password temporarily and it will be hashed on save
		setControlAtts(
			'passwordProtection',
			assign(
				{ ...passwordProtection },
				{
					password: newPassword,
					blockId: blockId,
				}
			)
		);
	};

	// Handle enable/disable toggle
	const handleToggleChange = (enabled) => {
		setControlAtts(
			'passwordProtection',
			assign(
				{ ...passwordProtection },
				{
					enablePasswordProtection: enabled,
					blockId: enabled ? blockId : '',
				}
			)
		);
	};

	// Handle custom message change
	const handleCustomMessageChange = (message) => {
		setControlAtts(
			'passwordProtection',
			assign(
				{ ...passwordProtection },
				{ customMessage: message }
			)
		);
	};

	const getStrengthColor = (strength) => {
		switch (strength) {
			case 'weak': return '#d63638';
			case 'medium': return '#dba617';
			case 'strong': return '#00a32a';
			default: return '#757575';
		}
	};

	const getStrengthText = (strength) => {
		switch (strength) {
			case 'weak': return __('Weak', 'block-visibility');
			case 'medium': return __('Medium', 'block-visibility');
			case 'strong': return __('Strong', 'block-visibility');
			default: return '';
		}
	};

	return (
		<div className="controls-panel-item password-protection-control">
			<h3 className="controls-panel-item__header has-icon">
				<span>{ __( 'Password Protection', 'block-visibility' ) }</span>
				{ enableNotices && (
					<InformationPopover
						message={ __(
							'The Password Protection control allows you to require a password before showing block content to visitors.',
							'block-visibility'
						) }
						link={ links.editor.passwordProtection || '#' }
						position="bottom center"
					/>
				) }
			</h3>
			<div className="controls-panel-item__control-fields">
				<div className="control-fields-item">
					<ToggleControl
						label={ __( 'Enable password protection', 'block-visibility' ) }
						checked={ enablePasswordProtection }
						onChange={ handleToggleChange }
						help={ enablePasswordProtection 
							? __( 'This block will require a password to view.', 'block-visibility' )
							: __( 'This block will be visible to everyone.', 'block-visibility' )
						}
					/>
				</div>

				{ enablePasswordProtection && (
					<>
						<div className="control-fields-item">
							<div style={{ position: 'relative' }}>
								<TextControl
									label={ __( 'Password', 'block-visibility' ) }
									type={ showPassword ? 'text' : 'password' }
									value={ password }
									onChange={ handlePasswordChange }
									placeholder={ __( 'Enter a strong password', 'block-visibility' ) }
									help={ __( 'Choose a strong password that visitors will need to enter to view this block.', 'block-visibility' ) }
								/>
								<Button
									icon={ showPassword ? unseen : seen }
									onClick={ () => setShowPassword( !showPassword ) }
									label={ showPassword ? __( 'Hide password', 'block-visibility' ) : __( 'Show password', 'block-visibility' ) }
									style={{
										position: 'absolute',
										right: '8px',
										top: '28px',
										background: 'transparent',
										border: 'none',
										padding: '4px',
									}}
								/>
							</div>
							
							{ password && passwordStrength && (
								<div style={{ 
									marginTop: '8px',
									fontSize: '12px',
									color: getStrengthColor(passwordStrength)
								}}>
									{ __( 'Password strength:', 'block-visibility' ) } { getStrengthText(passwordStrength) }
								</div>
							) }

							{ password && passwordStrength === 'weak' && (
								<Notice status="warning" isDismissible={ false } className="bv-password-strength-notice">
									{ __( 'Consider using a stronger password with a mix of uppercase, lowercase, numbers, and special characters.', 'block-visibility' ) }
								</Notice>
							) }
						</div>

						<div className="control-fields-item">
							<TextareaControl
								label={ __( 'Custom message (optional)', 'block-visibility' ) }
								value={ customMessage }
								onChange={ handleCustomMessageChange }
								placeholder={ __( 'This content is password protected. Please enter the password to view:', 'block-visibility' ) }
								help={ __( 'Customize the message shown to visitors before they enter the password.', 'block-visibility' ) }
								rows={ 3 }
							/>
						</div>

						{ enableNotices && (
							<Notice status="info" isDismissible={ false }>
								{ __( 'The password will be securely hashed and cannot be viewed in the page source code.', 'block-visibility' ) }
							</Notice>
						) }
					</>
				) }
			</div>
		</div>
	);
}
