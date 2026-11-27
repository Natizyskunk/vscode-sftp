import { COMMAND_CREATE_FILE } from '../constants';
import { createRemoteFile } from '../fileHandlers';
import { createRemoteEntryCommand } from './abstract/fileCommands';

export default createRemoteEntryCommand(COMMAND_CREATE_FILE, 'file', createRemoteFile);
