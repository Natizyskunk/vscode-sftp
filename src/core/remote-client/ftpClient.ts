// Only types at the top: basic-ftp is loaded on the first connection, not at activation.
import type { Client } from 'basic-ftp';
import RemoteClient, { ConnectOption } from './remoteClient';

// Send NOOP when the connection has been idle this long, so servers don't drop it.
const KEEPALIVE_INTERVAL = 10 * 1000;
// Inactivity timeout for control/data sockets while a command or transfer is running.
const MIN_TASK_TIMEOUT = 30 * 1000;

type DisconnectListener = (reason: string) => void;

/**
 * FTP(S) client based on basic-ftp.
 *
 * basic-ftp can only run one command at a time per connection, so every operation
 * must go through `run()`, which serializes them.
 */
export default class FTPClient extends RemoteClient {
  protected _client: Client;

  private _queue: Promise<unknown> = Promise.resolve();
  private _pendingTasks = 0;
  private _lastActivity = Date.now();
  private _keepaliveTimer: ReturnType<typeof setInterval> | undefined;
  private _connected = false;
  private _disconnected = false;
  private _disconnectListeners: DisconnectListener[] = [];

  _initClient() {
    const timeout = Math.max(this._option.connectTimeout || 0, MIN_TASK_TIMEOUT);
    // eslint-disable-next-line @typescript-eslint/no-require-imports -- loaded lazily
    const basicFtp: typeof import('basic-ftp') = require('basic-ftp');
    return new basicFtp.Client(timeout);
  }

  _hasProvideAuth(connectOption: ConnectOption) {
    // eslint-disable-next-line eqeqeq
    return connectOption.password != undefined;
  }

  async _doConnect(connectOption: ConnectOption): Promise<void> {
    const {
      host,
      port,
      username,
      password,
      secure,
      secureOptions,
      connectTimeout = 3 * 1000,
      debug,
    } = connectOption;
    const ftp = this._client.ftp;

    if (debug) {
      ftp.verbose = true;
      ftp.log = (message: string) => debug(message);
    }

    // Every way a basic-ftp connection can end (server FIN, socket error, timeout,
    // close()) goes through closeWithError, so this is where we detect disconnects.
    const closeWithError = ftp.closeWithError.bind(ftp);
    ftp.closeWithError = (err: Error) => {
      closeWithError(err);
      this._handleDisconnect(err.message);
    };

    const access = this._client.access({
      host,
      port,
      user: username,
      password,
      secure,
      secureOptions: secureOptions as any,
    });
    // Avoid an unhandled rejection if the timeout below wins the race.
    access.catch(() => undefined);

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(new Error('Timeout while connecting to server'));
      }, connectTimeout);
    });

    try {
      await Promise.race([access, timeout]);
    } catch (error) {
      this._client.close();
      throw error;
    } finally {
      clearTimeout(timer!);
    }

    // Use plain LIST like the previous ftp library did, so listings (and therefore
    // modification times and visibility of dotfiles) behave exactly as before.
    this._client.availableListCommands = ['LIST'];

    this._connected = true;
    this._lastActivity = Date.now();
    this._startKeepalive();
  }

  /**
   * Run an operation on the connection. Operations are executed one at a time,
   * in the order they were submitted.
   */
  run<T>(task: (client: Client) => Promise<T>): Promise<T> {
    this._pendingTasks += 1;
    const result = this._queue.then(() => task(this._client));
    const settled = result.then(
      () => undefined,
      () => undefined
    );
    this._queue = settled;
    settled.then(() => {
      this._pendingTasks -= 1;
      this._lastActivity = Date.now();
    });
    return result;
  }

  onDisconnected(cb: DisconnectListener) {
    this._disconnectListeners.push(cb);
  }

  end() {
    this._stopKeepalive();
    if (!this._client.closed) {
      this._client.close();
    }
  }

  getFsClient() {
    return this._client;
  }

  private _handleDisconnect(reason: string) {
    // Connection failures during connect are reported through the rejected connect promise.
    if (!this._connected || this._disconnected) {
      return;
    }
    this._disconnected = true;
    this._stopKeepalive();
    this._disconnectListeners.forEach(cb => cb(reason));
  }

  private _startKeepalive() {
    this._stopKeepalive();
    this._keepaliveTimer = setInterval(() => {
      const idle = Date.now() - this._lastActivity >= KEEPALIVE_INTERVAL;
      if (this._pendingTasks === 0 && idle && !this._client.closed) {
        // A failing NOOP closes the connection, which is reported through onDisconnected.
        this.run(client => client.send('NOOP')).catch(() => undefined);
      }
    }, KEEPALIVE_INTERVAL);
  }

  private _stopKeepalive() {
    if (this._keepaliveTimer) {
      clearInterval(this._keepaliveTimer);
      this._keepaliveTimer = undefined;
    }
  }
}
