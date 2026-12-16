import security from 'eslint-plugin-security';
import nounsanitized from 'eslint-plugin-no-unsanitized';

export default [security.configs.recommended, nounsanitized.configs.recommended];
