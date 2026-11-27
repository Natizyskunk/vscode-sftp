// ESLint flat config (replaces tslint, which has been deprecated since 2019).
import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    // git.d.ts is a copy of the type definitions shipped by VS Code's Git extension.
    ignores: ['dist/**', 'out/**', 'node_modules/**', '_debug/**', 'src/modules/git/git.d.ts'],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: {
      globals: {
        ...globals.node,
      },
    },
    rules: {
      // Carried over from tslint.json
      eqeqeq: ['error', 'always'],
      curly: ['error', 'multi-line'],
      'no-bitwise': 'error',
      'no-unused-expressions': 'off',
      '@typescript-eslint/no-unused-expressions': 'error',

      // tslint didn't forbid `any` either; tightening types is a separate cleanup.
      '@typescript-eslint/no-explicit-any': 'off',
      // Unused locals are already caught by tsc (noUnusedLocals). Unused parameters
      // and caught errors are common in callbacks and overrides, so don't report them.
      '@typescript-eslint/no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none' }],

      // Rules tslint didn't enforce. They flag existing code, so they are warnings
      // for now: visible in the editor and in `npm run lint`, but not blocking.
      'prefer-rest-params': 'warn',
      'prefer-const': 'warn',
      'no-var': 'warn',
      'no-case-declarations': 'warn',
      'no-prototype-builtins': 'warn',
      'no-empty': 'warn',
      'no-useless-escape': 'warn',
      'no-async-promise-executor': 'warn',
      'no-useless-assignment': 'warn',
      '@typescript-eslint/no-this-alias': 'warn',
      '@typescript-eslint/ban-ts-comment': 'warn',
      // `import x = require('x')` is the correct form for CommonJS modules that export a
      // function (e.g. lodash.debounce, ignore), so only plain require() calls are flagged.
      '@typescript-eslint/no-require-imports': ['warn', { allowAsImport: true }],
    },
  },
  {
    files: ['**/*.js', '**/*.mjs'],
    rules: {
      '@typescript-eslint/no-require-imports': 'off',
    },
  },
  {
    files: ['test/**', '**/__tests__/**', '__mocks__/**'],
    languageOptions: {
      globals: {
        ...globals.jest,
      },
    },
    rules: {
      // jest.mock() factories and the JavaScript test servers are loaded with require().
      '@typescript-eslint/no-require-imports': 'off',
    },
  }
);
