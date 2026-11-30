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

describe('validation error messages (the same as joi gave)', () => {
  const message = config => validateConfig(config).message;

  test.each([
    [{ host: 'h', username: 'u' }, '"remotePath" is required'],
    [{ ...base(), host: '' }, '"host" is not allowed to be empty'],
    [{ ...base(), port: '22' }, '"port" must be a number'],
    [{ ...base(), port: 22.5 }, '"port" must be an integer'],
    [{ ...base(), protocol: 'scp' }, '"protocol" must be one of [sftp, ftp, local]'],
    [{ ...base(), password: 1 }, '"password" must be a string'],
    [{ ...base(), ignore: ['a', 1] }, '"ignore[1]" must be a string'],
    [{ ...base(), watcher: { files: true } }, '"watcher.files" must be a string'],
    [{ ...base(), watcher: [] }, '"watcher" must be of type object'],
    [{ ...base(), filePerm: true }, '"filePerm" must be one of [string, number]'],
    [{ ...base(), filePerm: 6.5 }, '"filePerm" must be an integer'],
    [{ ...base(), interactiveAuth: ['ok', 2] }, '"interactiveAuth[1]" must be a string'],
    [{ ...base(), remoteExplorer: { order: '1' } }, '"remoteExplorer.order" must be a number'],
    [{ ...base(), concurrency: 2 ** 60 }, '"concurrency" must be a safe number'],
    ['sftp', '"value" must be of type object'],
  ])('%j', (config, expected) => {
    expect(message(config)).toBe(expected);
  });

  test('null is only accepted where the schema allows it', () => {
    valid({ ...base(), password: null, secureOptions: null, watcher: { files: null } });
    invalid({ ...base(), host: null });
    invalid({ ...base(), port: null });
  });

  test('numbers above 2^53 are accepted where joi had .unsafe()', () => {
    valid({ ...base(), remoteTimeOffsetInHours: 2 ** 60, remoteExplorer: { order: 2 ** 60 } });
  });
});
