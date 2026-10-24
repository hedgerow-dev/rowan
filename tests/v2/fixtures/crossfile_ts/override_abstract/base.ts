export abstract class Tool {
  abstract exec(arg: string): string;

  invoke(arg: string): string {
    return this.exec(arg);
  }
}
