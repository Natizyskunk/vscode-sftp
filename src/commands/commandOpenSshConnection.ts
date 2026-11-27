import * as vscode from 'vscode';
import { COMMAND_OPEN_CONNECTION_IN_TERMINAL } from '../constants';
import { getAllFileService } from '../modules/serviceManager';
import { ExplorerRoot } from '../modules/remoteExplorer';
import { interpolate } from '../utils';
import { checkCommand } from './abstract/createCommand';

const isWindows = process.platform === 'win32';

function shouldUseAgent(config) {
  return typeof config.agent === 'string' && config.agent.length > 0;
}

function adaptPath(filepath) {
  if (isWindows) {
    return filepath.replace(/\\\\/g, '\\');
  }

  // convert to unix style
  return filepath.replace(/\\\\/g, '/').replace(/\\/g, '/');
}

export type ShellKind = 'posix' | 'powershell' | 'cmd';

/** Which quoting rules the integrated terminal's shell uses. */
export function shellKind(
  shellPath: string = (vscode.env as any).shell || process.env.SHELL || process.env.ComSpec || '',
  platform: string = process.platform
): ShellKind {
  const name = shellPath.toLowerCase().split(/[\\/]/).pop() || '';
  if (/^(pwsh|powershell)(\.exe)?$/.test(name)) return 'powershell';
  if (/^cmd(\.exe)?$/.test(name)) return 'cmd';
  if (!name) return platform === 'win32' ? 'powershell' : 'posix';
  return 'posix';
}

/** Quote `arg` for `kind` unless it only contains characters that are safe unquoted. */
export function quoteArg(arg: string, kind: ShellKind): string {
  if (/^[\w@%+=:,./~-]+$/.test(arg)) {
    return arg;
  }
  switch (kind) {
    case 'powershell':
      return `'${arg.replace(/'/g, "''")}'`;
    case 'cmd':
      return `"${arg.replace(/"/g, '""')}"`;
    default:
      return `'${arg.replace(/'/g, `'\\''`)}'`;
  }
}

export function buildSshCommand(
  config: { host: string; port?: number; username?: string; privateKeyPath?: string },
  kind: ShellKind,
  customParams?: string
): string {
  const args = ['ssh', '-t'];
  if (config.port) {
    args.push('-p', String(config.port));
  }
  if (config.privateKeyPath) {
    args.push('-i', quoteArg(adaptPath(config.privateKeyPath), kind));
  }
  args.push(quoteArg(config.username ? `${config.username}@${config.host}` : config.host, kind));
  // Custom parameters come last and as written: they may contain a remote command.
  if (customParams) {
    args.push(customParams);
  }
  return args.join(' ');
}

export default checkCommand({
  id: COMMAND_OPEN_CONNECTION_IN_TERMINAL,

  async handleCommand(exploreItem?: ExplorerRoot) {
    let remoteConfig;
    if (exploreItem && exploreItem.explorerContext) {
      remoteConfig = exploreItem.explorerContext.config;
      if (remoteConfig.protocol !== 'sftp') {
        vscode.window.showInformationMessage('Open SSH in Terminal is only available for SFTP connections.');
        return;
      }
    } else {
      const remoteItems = getAllFileService().reduce<
        { label: string; description: string; config: any }[]
      >((result, fileService) => {
        const config = fileService.getConfig();
        if (config.protocol === 'sftp') {
          result.push({
            label: config.name || config.remotePath,
            description: config.host,
            config,
          });
        }
        return result;
      }, []);
      if (remoteItems.length <= 0) {
        vscode.window.showInformationMessage('There is no SFTP configuration to open a terminal for.');
        return;
      }

      const item = await vscode.window.showQuickPick(remoteItems, {
        placeHolder: 'Select a folder...',
      });
      if (item === undefined) {
        return;
      }

      remoteConfig = item.config;
    }

    const sshCommand = buildSshCommand(
      {
        host: remoteConfig.host,
        port: remoteConfig.port,
        username: remoteConfig.username,
        // With an agent, ssh picks the key itself.
        privateKeyPath: shouldUseAgent(remoteConfig) ? undefined : remoteConfig.privateKeyPath,
      },
      shellKind(),
      remoteConfig.sshCustomParams &&
        interpolate(remoteConfig.sshCustomParams, { remotePath: remoteConfig.remotePath })
    );
    const terminal = vscode.window.createTerminal(remoteConfig.name);
    terminal.sendText(sshCommand);
    terminal.show();
  },
});
