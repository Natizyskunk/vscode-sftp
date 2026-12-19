import * as Client from 'ftp';
import RemoteClient, { ConnectOption } from './remoteClient';

// tslint:disable
Client.prototype._send = function(cmd: string, cb: (err: Error) => void, promote: boolean) {
  if (cmd !== undefined && this._closed) {
    // The connection is gone: fail now instead of queueing a command that is never sent.
    if (typeof cb === 'function') {
      setImmediate(() => cb(new Error(`FTP connection closed before sending ${cmd.split(' ')[0]}`)));
    }
    return;
  }
  clearTimeout(this._keepalive);
  if (cmd !== undefined) {
    if (promote) this._queue.unshift({ cmd: cmd, cb: cb });
    else this._queue.push({ cmd: cmd, cb: cb });

    if (cmd === 'ABOR') {
      if (this._pasvSocket) this._pasvSocket.aborting = true;
      this._debug && this._debug('[connection] > ' + cmd);
      this._socket.write(cmd + '\r\n');
      return;
    }
  }
  var queueLen = this._queue.length;
  if (!this._curReq && queueLen && this._socket && this._socket.readable) {
    this._curReq = this._queue.shift();
    if (this._curReq.cmd !== 'ABOR') {
      this._debug && this._debug('[connection] > ' + this._curReq.cmd);
      this._socket.write(this._curReq.cmd + '\r\n');
    }
  } else if (!this._curReq && !queueLen && this._ending) this._reset();
};

// ftp drops the pending commands on reset (connection closed or ended) without calling
// them back, so whoever waits on them, a transfer for example, waits forever.
const originalReset = Client.prototype._reset;
Client.prototype._reset = function() {
  const pending = [this._curReq].concat(this._queue || []).filter(
    req => req && req.cmd && req.cmd !== 'NOOP' && typeof req.cb === 'function'
  );
  this._closed = true;
  originalReset.call(this);
  if (pending.length) {
    setImmediate(() =>
      pending.forEach(req => {
        try {
          req.cb(new Error(`FTP connection closed before the reply to ${req.cmd.split(' ')[0]}`));
        } catch (error) {
          // the callback's own failure is not ours to report
        }
      })
    );
  }
};

const originalConnect = Client.prototype.connect;
Client.prototype.connect = function(...args) {
  this._closed = false;
  return originalConnect.apply(this, args);
};
// tslint:enable

Client.prototype.setLastMod = function(path: string, date: Date, cb) {
  const dateStr =
    date.getUTCFullYear() +
    ('00' + (date.getUTCMonth() + 1)).slice(-2) +
    ('00' + date.getUTCDate()).slice(-2) +
    ('00' + date.getUTCHours()).slice(-2) +
    ('00' + date.getUTCMinutes()).slice(-2) +
    ('00' + date.getUTCSeconds()).slice(-2);

  this._send('MFMT ' + dateStr + ' ' + path, cb);
};

export default class FTPClient extends RemoteClient {
  // ftp never times out a command waiting for its reply. When the server never answers
  // (half-open connection after a network change, a lost data connection), that command
  // and everything queued behind it hang until VS Code is reloaded. Close the connection
  // instead, so the pending commands fail and the next operation reconnects.
  static noReplyTimeout = 60 * 1000;
  static watchdogInterval = 5 * 1000;

  private connected: boolean = false;

  _initClient() {
    return new Client();
  }

  _hasProvideAuth(connectOption: ConnectOption) {
    // tslint:disable-next-line triple-equals
    return connectOption.password != undefined;
  }

  _doConnect(connectOption: ConnectOption): Promise<void> {
    this.onDisconnected(() => {
      this.connected = false;
    });

    const { username, connectTimeout = 3 * 1000, ...option } = connectOption;
    return new Promise<void>((resolve, reject) => {
      setTimeout(() => {
        if (!this.connected) {
          this.end();
          reject(new Error('Timeout while connecting to server'));
        }
      }, connectTimeout);

      this._client
        .on('ready', () => {
          this.connected = true;
          this._watchReplies();
          if (option.passive) {
            this._client._pasv(resolve);
          } else {
            resolve();
          }
        })
        .on('error', err => {
          reject(err);
        })
        .connect({
          keepalive: 1000 * 10, // 10 secs, original
          // keepalive: 1000 * 600, // 10 mins
          // keepalive: 1000 * 1800, // 30 mins
          pasvTimeout: connectTimeout,
          ...option,
          connTimeout: connectTimeout,
          user: username,
        });
    });
  }

  end() {
    return this._client.end();
  }

  private _watchReplies() {
    const client = this._client;
    const socket = client._socket;
    let watched;
    let lastActivity = Date.now();
    socket.on('data', () => {
      lastActivity = Date.now();
    });
    const timer = setInterval(() => {
      if (client._closed || client._socket !== socket) {
        clearInterval(timer);
        return;
      }
      if (client._curReq !== watched) {
        watched = client._curReq;
        lastActivity = Date.now();
        return;
      }
      if (watched && Date.now() - lastActivity > FTPClient.noReplyTimeout) {
        clearInterval(timer);
        const cmd = String(watched.cmd).split(' ')[0];
        socket.destroy(
          new Error(`No reply to ${cmd} for ${FTPClient.noReplyTimeout / 1000}s, closing the FTP connection`)
        );
      }
    }, FTPClient.watchdogInterval);
    if (timer.unref) {
      timer.unref();
    }
  }

  getFsClient() {
    return this._client;
  }
}
