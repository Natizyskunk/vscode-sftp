import { Uri, window } from 'vscode';
import logger from '../../logger';
import { reportError } from '../../helper';
import { handleCtxFromUri, allHandleCtxFromUri, FileHandlerContext } from '../../fileHandlers';
import Command from './command';

interface BaseCommandOption {
  id: string;
  name?: string;
}

interface CommandOption extends BaseCommandOption {
  handleCommand: (this: Command, ...args: any[]) => unknown | Promise<unknown>;
}

interface FileCommandOption extends BaseCommandOption {
  handleFile: (ctx: FileHandlerContext) => Promise<unknown>;
  getFileTarget: (...args: any[]) => undefined | Uri | Uri[] | Promise<undefined | Uri | Uri[]>;
}

function checkType<T>() {
  return (a: T) => a;
}

export const checkCommand = checkType<CommandOption>();
export const checkFileCommand = checkType<FileCommandOption>();

export function createCommand(commandOption: CommandOption & { name: string }) {
  return class NormalCommand extends Command {
    constructor() {
      super();
      this.id = commandOption.id;
      this.name = commandOption.name;
    }

    doCommandRun(...args) {
      // Return the promise so Command.run() waits for it and reports its errors.
      return commandOption.handleCommand.apply(this, args);
    }
  };
}

function createFileCommandClass(
  commandOption: FileCommandOption & { name: string },
  contextsFor: (uri: Uri) => FileHandlerContext[],
  confirm?: () => Thenable<boolean>
) {
  return class FileCommand extends Command {
    constructor() {
      super();
      this.id = commandOption.id;
      this.name = commandOption.name;
    }

    protected async doCommandRun(...args) {
      if (confirm && !(await confirm())) {
        return;
      }

      const target = await commandOption.getFileTarget(...args);
      if (!target) {
        logger.warn(`The "${this.name}" command get canceled because of missing targets.`);
        return;
      }

      const targetList: Uri[] = Array.isArray(target) ? target : [target];
      const pendingTasks = targetList.map(async uri => {
        try {
          await Promise.all(contextsFor(uri).map(ctx => commandOption.handleFile(ctx)));
        } catch (error) {
          reportError(error);
        }
      });

      await Promise.all(pendingTasks);
    }
  };
}

/** Runs the command for the active profile. */
export function createFileCommand(commandOption: FileCommandOption & { name: string }) {
  return createFileCommandClass(commandOption, uri => [handleCtxFromUri(uri)]);
}

/** Ask before running a command against every profile. */
export function confirmAllProfiles(): Thenable<boolean> {
  return window
    .showInformationMessage('Are you sure you want to upload to all profiles?', 'Yes', 'No')
    .then(answer => answer === 'Yes');
}

/** Runs the command once for every profile, after asking the user. */
export function createFileMultiCommand(commandOption: FileCommandOption & { name: string }) {
  return createFileCommandClass(commandOption, allHandleCtxFromUri, confirmAllProfiles);
}
