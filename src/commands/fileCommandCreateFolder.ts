import { COMMAND_CREATE_FOLDER } from '../constants';
import { createRemoteFolder } from '../fileHandlers';
import { createRemoteEntryCommand } from './abstract/fileCommands';

export default createRemoteEntryCommand(COMMAND_CREATE_FOLDER, 'folder', createRemoteFolder);
