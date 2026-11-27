import { COMMAND_LIST_ALL } from '../constants';
import { listCommand } from './abstract/fileCommands';
import { selectFileFromAll } from './shared';

export default listCommand(COMMAND_LIST_ALL, selectFileFromAll, { ignore: null });
