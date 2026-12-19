import * as net from 'net';
import FTPClient from '../ftpClient';

// A server that logs in, answers "SITE OK" and never answers "SITE HANG".
function startServer(): Promise<net.Server> {
  const server = net.createServer(socket => {
    socket.on('error', () => undefined);
    socket.write('220 test server\r\n');
    socket.on('data', data =>
      data
        .toString()
        .split('\r\n')
        .filter(Boolean)
        .forEach(line => {
          const cmd = line.split(' ')[0].toUpperCase();
          if (cmd === 'USER') socket.write('331 password required\r\n');
          else if (cmd === 'PASS') socket.write('230 logged in\r\n');
          else if (cmd === 'FEAT') socket.write('211 end\r\n');
          else if (cmd === 'TYPE') socket.write('200 type set\r\n');
          else if (cmd === 'NOOP') socket.write('200 ok\r\n');
          else if (line.toUpperCase() === 'SITE OK') socket.write('200 ok\r\n');
        })
    );
  });
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server)));
}

const site = (ftp, arg: string): Promise<string> =>
  new Promise(resolve => ftp.site(arg, err => resolve(err ? err.message : 'ok')));

const within = <T>(ms: number, promise: Promise<T>): Promise<T | 'no answer'> =>
  Promise.race([promise, new Promise<'no answer'>(resolve => setTimeout(() => resolve('no answer'), ms))]);

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

describe('FTPClient without a reply from the server', () => {
  let server: net.Server;
  let client: FTPClient;
  let ftp;
  let closed: boolean;

  beforeAll(() => {
    FTPClient.noReplyTimeout = 500;
    FTPClient.watchdogInterval = 50;
  });

  beforeEach(async () => {
    server = await startServer();
    client = new FTPClient({} as any);
    ftp = client.getFsClient();
    closed = false;
    ftp.on('close', () => (closed = true));
    ftp.on('error', () => undefined);
    const { port } = server.address() as net.AddressInfo;
    await client.connect(
      { host: '127.0.0.1', port, username: 'user', password: 'pass', connectTimeout: 2000 } as any,
      { askForPasswd: async () => undefined }
    );
  });

  afterEach(() => {
    ftp.destroy();
    server.close();
  });

  test('keeps an idle connection that answers', async () => {
    expect(await site(ftp, 'OK')).toBe('ok');
    await sleep(800);
    expect(closed).toBe(false);
    expect(await site(ftp, 'OK')).toBe('ok');
  });

  test('fails a command that gets no reply, and the commands queued behind it', async () => {
    const stuck = site(ftp, 'HANG');
    const queued = site(ftp, 'OK');
    expect(await within(3000, stuck)).toMatch(/closed before the reply to SITE/);
    expect(await within(3000, queued)).toMatch(/closed before the reply to SITE/);
    expect(closed).toBe(true);
  });

  test('fails a command on a closed connection at once', async () => {
    await within(3000, site(ftp, 'HANG'));
    expect(await within(500, site(ftp, 'OK'))).toMatch(/closed before sending SITE/);
  });
});
