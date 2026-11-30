// Only types at the top: ssh2 is loaded on the first connection, not at activation (it
// takes ~40 ms, and the extension activates in every window).
import type { Client, SFTPWrapper } from 'ssh2';
import upath from '../upath';
import RemoteClient, { ErrorCode, ConnectOption, Config } from './remoteClient';
import localFs from '../localFs';
import { FileSystem, RemoteFileSystem, SFTPFileSystem } from '../fs';
import logger from '../../logger';
import CustomError from '../customError';
import { limitFileDescriptors, resolveFdLimit } from './fdLimiter';

export default class SSHClient extends RemoteClient {
  protected _client: Client;
  private sftp: SFTPWrapper | undefined;
  private hoppingClients: SSHClient[];

  _initClient() {
    // eslint-disable-next-line @typescript-eslint/no-require-imports -- loaded lazily
    const ssh2: typeof import('ssh2') = require('ssh2');
    return new ssh2.Client();
  }

  _hasProvideAuth(connectOption: ConnectOption) {
    return (
      // interactiveAuth : boolean
      connectOption.interactiveAuth === true ||
      // or interactiveAuth : array of phrases
      (Array.isArray(connectOption.interactiveAuth) && !!connectOption.interactiveAuth.length) ||
      // or key defined
      ['password', 'agent', 'privateKeyPath'].some(
        // eslint-disable-next-line eqeqeq
        key => connectOption[key] != undefined
      )
    );
  }

  async _doConnect(
    connectOption: ConnectOption,
    config: Config
  ): Promise<void> {
    const { hop, ...option } = connectOption;

    let lastOption: ConnectOption = option;
    let fs: FileSystem | RemoteFileSystem = localFs;
    let sock;
    if (
      (Array.isArray(hop) && hop.length > 0) ||
      (hop && Object.keys(hop).length > 0)
    ) {
      this.hoppingClients = [];
      const connectOptions = Array.isArray(hop)
        ? [option].concat(hop)
        : [option, hop];
      lastOption = connectOptions.pop()!;

      for (let index = 0; index < connectOptions.length; index++) {
        const curOpt = connectOptions[index];
        if (curOpt.port === undefined) {
          curOpt.port = 22;
        }
        const preClient = this.hoppingClients[index - 1];
        if (preClient) {
          sock = await this._makeHopping(preClient, curOpt.host, curOpt.port);
          fs = new SFTPFileSystem(upath, {
            client: preClient,
          });
        }

        if (curOpt.privateKeyPath) {
          const buffer = await fs.readFile(curOpt.privateKeyPath);
          curOpt.privateKey = buffer.toString();
        }

        const client = new SSHClient(curOpt);
        this.hoppingClients.push(client);
        await client.connect({ ...curOpt, sock }, config);
      }

      const lastClient = this.hoppingClients[this.hoppingClients.length - 1];
      sock = await this._makeHopping(
        lastClient,
        lastOption.host,
        lastOption.port
      );
      fs = new SFTPFileSystem(upath, {
        client: lastClient,
      });
    }

    if (lastOption.privateKeyPath) {
      const buffer = await fs.readFile(lastOption.privateKeyPath);
      lastOption.privateKey = buffer.toString();
    }

    await this._connectSSHClient(this._client, { ...lastOption, sock }, config);
    const sftp = await this._getSftp(this._client);
    this.sftp = sftp;

    const fdLimit = resolveFdLimit(lastOption.limitOpenFilesOnRemote);
    if (fdLimit !== undefined) {
      limitFileDescriptors(sftp, fdLimit);
    }
  }

  private async _connectSSHClient(
    client,
    remoteOption: ConnectOption,
    config: Config
  ): Promise<any> {
    const {
      interactiveAuth,
      connectTimeout,
      ...option
    } = remoteOption;

    // explict compare to true, cause we want to distinct between string and true
    if (option.passphrase === true) {
      option.passphrase = await config.askForPasswd(
        `[${option.host}]: Enter your passphrase`
      );
      if (option.passphrase === undefined) {
        throw new CustomError(ErrorCode.CONNECT_CANCELLED, 'cancelled');
      }
    }

    return new Promise<void>((resolve, reject) => {
      if (interactiveAuth) {
        // Predefined answers (interactiveAuth: [...]) are used in order across all
        // rounds, e.g. the password in the first and an OTP in the second; anything
        // beyond them is asked for. The config array itself is never changed, so a
        // reconnect starts from the first answer again.
        const predefined = Array.isArray(interactiveAuth) ? interactiveAuth : [];
        let next = 0;
        const answerPrompts = async (prompts: Array<{ prompt: string }>) => {
          const answers: string[] = [];
          for (const { prompt } of prompts) {
            if (next < predefined.length) {
              answers.push(predefined[next++]);
              continue;
            }
            const answer = await config.askForPasswd(`[${option.host}]: ${prompt}`);
            if (answer === undefined) {
              throw new CustomError(ErrorCode.CONNECT_CANCELLED, 'cancelled');
            }
            answers.push(answer);
          }
          return answers;
        };
        client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
          answerPrompts(prompts).then(finish, error => {
            reject(error);
            client.end();
          });
        });
      }

      client
        .on('ready', () => {
          // ssh2 leaves Nagle's algorithm on, and OpenSSH only turns it off for
          // interactive sessions, not for SFTP. Together with delayed ACKs that adds
          // tens of milliseconds to SFTP requests; transfers get several times faster
          // without it.
          client.setNoDelay(true);
          resolve();
        })
        .on('error', err => {
          reject(new Error(`[${option.host}]: ${err.message}`));
        })
        .on('close', () => this.end())
        .on('end', () => this.end())
        .connect({
          keepaliveInterval: 1000 * 30,
          keepaliveCountMax: 2,
          readyTimeout: interactiveAuth
            ? Math.max(60 * 1000, connectTimeout || 0)
            : connectTimeout,
          ...option,
          tryKeyboard: !!interactiveAuth,
        });
    });
  }

  private _getSftp(client): Promise<any> {
    return new Promise((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) {
          reject(err);
          return;
        }

        resolve(sftp);
      });
    });
  }

  private _makeHopping(sshClient: SSHClient, dstHost, dstPort): Promise<any> {
    logger.info(`hopping from ${sshClient._option.host} to ${dstHost}`);
    return new Promise((resolve, reject) => {
      // Create a connect form 127.0.0.1:port to dstHost:dstPort
      sshClient._client.forwardOut(
        '127.0.0.1',
        sshClient._option.port,
        dstHost,
        dstPort,
        (error, stream) => {
          if (error) {
            return reject(error);
          }

          resolve(stream);
        }
      );
    });
  }

  end() {
    this._client.end();

    if (this.hoppingClients) {
      // last connect first end (copy: reverse() would change the order for the next call)
      [...this.hoppingClients].reverse().forEach(client => client.end());
    }
  }

  getFsClient() {
    return this.sftp;
  }
}
