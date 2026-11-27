jest.mock('../remoteFs', () => ({
  createRemoteIfNoneExist: jest.fn(() => Promise.resolve({})),
  removeRemoteFs: jest.fn(),
  remoteFsKey: (option: object) => JSON.stringify(option),
}));

import FileService from '../fileService';
import { removeRemoteFs } from '../remoteFs';

const config: any = {
  host: 'example.com',
  port: 22,
  username: 'user',
  protocol: 'sftp',
  remotePath: '/var/www',
  profiles: {
    dev: { host: 'dev.example.com' },
    prod: { host: 'prod.example.com' },
  },
};

describe('FileService.dispose (ISSUES #7)', () => {
  beforeEach(() => {
    (removeRemoteFs as jest.Mock).mockClear();
  });

  test('closes its connections even when the config has become invalid', async () => {
    const service = new FileService('/project', '/project', config);
    service.setConfigValidator(() => undefined);
    await service.getRemoteFileSystem(service.getConfig('dev'));

    // The user saves an invalid config: getConfig() now throws.
    service.setConfigValidator(() => ({ message: 'username is required' }));
    expect(() => service.getConfig('dev')).toThrow();

    expect(() => service.dispose()).not.toThrow();
    expect(removeRemoteFs).toHaveBeenCalledTimes(1);
    expect((removeRemoteFs as jest.Mock).mock.calls[0][0]).toMatchObject({ host: 'dev.example.com' });
  });

  test('also closes the connection of a profile that is no longer active', async () => {
    const service = new FileService('/project', '/project', config);
    service.setConfigValidator(() => undefined);
    await service.getRemoteFileSystem(service.getConfig('dev'));
    // The user switches to another profile.
    await service.getRemoteFileSystem(service.getConfig('prod'));

    service.dispose();
    const hosts = (removeRemoteFs as jest.Mock).mock.calls.map(call => call[0].host).sort();
    expect(hosts).toEqual(['dev.example.com', 'prod.example.com']);
  });
});

describe('transfer schedulers (ISSUES #36)', () => {
  test('a stopped scheduler no longer counts as transferring', () => {
    const service = new FileService('/project', '/project', config);
    const scheduler = service.createTransferScheduler(1);
    expect(service.isTransferring()).toBe(true);
    scheduler.stop();
    expect(service.isTransferring()).toBe(false);
  });
});
