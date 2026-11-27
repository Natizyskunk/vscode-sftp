import { reportError } from '../../helper';
import logger from '../../logger';

export default abstract class Command {
  id: string;
  name!: string;

  protected abstract doCommandRun(...args: any[]): Promise<void> | void;

  async run(...args) {
    logger.trace(`run command '${this.name}'`);
    try {
      await this.doCommandRun(...args);
    } catch (error) {
      reportError(error);
    }
  }
}
