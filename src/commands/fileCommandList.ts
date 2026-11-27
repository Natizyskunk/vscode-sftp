import { COMMAND_LIST } from '../constants';
import { listCommand } from './abstract/fileCommands';
import { selectFile } from './shared';

export default listCommand(COMMAND_LIST, selectFile);
