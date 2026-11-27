const mockInstances: any[] = [];
jest.mock('../fs', () => {
  class FakeFs {
    disconnect: () => void = () => undefined;
    end = jest.fn();
    connectResult: Promise<void>;
    constructor() {
      mockInstances.push(this);
      this.connectResult = mockInstances.length === 1 ? Promise.reject(new Error('refused')) : new Promise(() => undefined);
    }
    connect() {
      return this.connectResult;
    }
    onDisconnected(cb: () => void) {
      this.disconnect = cb;
    }
  }
  return { ...jest.requireActual('../fs'), SFTPFileSystem: FakeFs, FTPFileSystem: FakeFs };
});

import { createRemoteIfNoneExist, remoteFsKey } from '../remoteFs';

describe('connection cache key (ISSUES #23)', () => {
  test('options that differ only in nested values get different keys', () => {
    const base = { host: 'h', username: 'u', password: 'p' };
    expect(remoteFsKey({ ...base, hop: { host: 'jump1' } })).not.toBe(remoteFsKey({ ...base, hop: { host: 'jump2' } }));
    expect(remoteFsKey({ ...base, algorithms: { cipher: ['a'] } })).not.toBe(remoteFsKey({ ...base, algorithms: { cipher: ['b'] } }));
  });

  test('values are not run together', () => {
    expect(remoteFsKey({ host: 'a', username: 'bc' })).not.toBe(remoteFsKey({ host: 'ab', username: 'c' }));
  });

  test('key order does not matter', () => {
    expect(remoteFsKey({ host: 'h', port: 22 })).toBe(remoteFsKey({ port: 22, host: 'h' }));
  });
});

describe('reconnecting (ISSUES #48)', () => {
  test('a late disconnect of a failed connection does not end the new one', async () => {
    const option = { protocol: 'sftp', host: 'late.example.com', connectTimeout: 1000 };
    await expect(createRemoteIfNoneExist(option)).rejects.toThrow('refused');

    createRemoteIfNoneExist(option); // second attempt, still connecting
    const [first, second] = mockInstances;
    first.disconnect(); // the old client finally reports 'close'

    expect(second.end).not.toHaveBeenCalled();
  });
});
