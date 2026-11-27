// Validates configs with the extension's real schema (src/modules/config.ts).
const { validateConfig } = require('../src/modules/config');

const base = () => ({
  host: 'host',
  port: 22,
  username: 'username',
  protocol: 'sftp',
  remotePath: '/',
});

const valid = config => expect(validateConfig(config)).toBeUndefined();
const invalid = config => expect(validateConfig(config)).toBeDefined();

describe('config validation', () => {
  test('a full config', () => {
    valid({
      ...base(),
      password: null,
      agent: null,
      privateKeyPath: null,
      interactiveAuth: false,
      uploadOnSave: false,
      useTempFile: false,
      openSsh: false,
      downloadOnOpen: 'confirm',
      watcher: { files: false, autoUpload: false, autoDelete: false },
      ignore: ['**/.vscode', '**/.git', '**/.DS_Store'],
      syncOption: { delete: false, skipCreate: false, ignoreExisting: false, update: true },
      remoteExplorer: { filesExclude: ['node_modules'], order: 1 },
    });
  });

  test('host, username and remotePath are required', () => {
    valid(base());
    for (const key of ['host', 'username', 'remotePath']) {
      const config = base();
      delete config[key];
      invalid(config);
    }
  });

  test('unknown keys are allowed', () => {
    valid({ ...base(), somethingNew: 1 });
  });

  test('protocol must be sftp, ftp or local', () => {
    valid({ ...base(), protocol: 'ftp' });
    invalid({ ...base(), protocol: 'unknown' });
  });

  test('secure is true, false or "implicit"', () => {
    valid({ ...base(), protocol: 'ftp', secure: true });
    valid({ ...base(), protocol: 'ftp', secure: 'implicit' });
    invalid({ ...base(), protocol: 'ftp', secure: 'control' });
  });

  test('watcher.files is a pattern, false or null', () => {
    valid({ ...base(), watcher: { files: false } });
    valid({ ...base(), watcher: { files: '**/*.js' } });
    valid({ ...base(), watcher: { files: null } });
    valid({ ...base(), watcher: {} });
    invalid({ ...base(), watcher: { files: true } });
  });

  test('ignore is an array of strings', () => {
    valid({ ...base(), ignore: [] });
    invalid({ ...base(), ignore: ['ok', 1] });
    invalid({ ...base(), ignore: '.git' });
  });

  test('interactiveAuth is a boolean or a list of answers', () => {
    valid({ ...base(), interactiveAuth: true });
    valid({ ...base(), interactiveAuth: ['password', 'otp'] });
    invalid({ ...base(), interactiveAuth: [1] });
  });

  test('options that used to be unchecked are validated (ISSUES #41)', () => {
    valid({ ...base(), remote: 'myremote', defaultProfile: 'dev' });
    valid({ ...base(), filePerm: '644', dirPerm: 755 });
    valid({ ...base(), limitOpenFilesOnRemote: true });
    valid({ ...base(), limitOpenFilesOnRemote: 500 });
    invalid({ ...base(), filePerm: true });
    invalid({ ...base(), limitOpenFilesOnRemote: 'number' });
    invalid({ ...base(), remote: 1 });
  });
});
