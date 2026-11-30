// ssh2, basic-ftp and ssh-config take ~70 ms to load, and the extension activates in every window
// (onStartupFinished). They must load on the first connection, not with the extension.
let mockLoaded: string[] = [];
jest.mock('ssh2', () => {
  mockLoaded.push('ssh2');
  return jest.requireActual('ssh2');
});
jest.mock('ssh-config', () => {
  mockLoaded.push('ssh-config');
  return jest.requireActual('ssh-config');
});
jest.mock('basic-ftp', () => {
  mockLoaded.push('basic-ftp');
  return jest.requireActual('basic-ftp');
});

test('loading the extension does not load ssh2, basic-ftp or ssh-config', () => {
  mockLoaded = [];
  require('../src/extension');
  expect(mockLoaded).toEqual([]);
});

test('creating the clients does', () => {
  const { SSHClient, FTPClient } = require('../src/core/remote-client');
  new SSHClient({ host: 'h' });
  new FTPClient({ host: 'h' });
  expect(mockLoaded.sort()).toEqual(['basic-ftp', 'ssh2']);
});

test('ssh-config is loaded when a config is resolved against ~/.ssh/config', () => {
  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  const sshConfigPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sftp-lazy-')), 'config');
  fs.writeFileSync(sshConfigPath, 'Host h\n  Port 2222\n');
  try {
    const { FileService } = require('../src/core');
    const config = { host: 'h', username: 'u', remotePath: '/', protocol: 'sftp', sshConfigPath };
    expect(new FileService('/base', '/base', config).getConfig().port).toBe(2222);
    expect(mockLoaded).toContain('ssh-config');
  } finally {
    fs.rmSync(path.dirname(sshConfigPath), { recursive: true, force: true });
  }
});
