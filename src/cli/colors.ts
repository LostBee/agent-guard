export interface ColorOptions {
  noColorFlag?: boolean;
  isTTY?: boolean;
  env?: Record<string, string | undefined>;
}

export interface Palette {
  readonly enabled: boolean;
  bold(text: string): string;
  dim(text: string): string;
  red(text: string): string;
  brightRed(text: string): string;
  yellow(text: string): string;
  cyan(text: string): string;
  green(text: string): string;
  gray(text: string): string;
  magenta(text: string): string;
  bgRedWhite(text: string): string;
  bgYellowBlack(text: string): string;
  bgCyanBlack(text: string): string;
}

const RESET = '\x1b[0m';

function wrap(code: string, enabled: boolean): (text: string) => string {
  if (!enabled) {
    return (text: string) => text;
  }
  return (text: string) => `${code}${text}${RESET}`;
}

export function shouldUseColor(options: ColorOptions = {}): boolean {
  if (options.noColorFlag) {
    return false;
  }
  const env = options.env ?? process.env;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') {
    return false;
  }
  if (env.FORCE_COLOR === '0') {
    return false;
  }
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '') {
    return true;
  }
  return Boolean(options.isTTY);
}

export function createPalette(enabled: boolean): Palette {
  return {
    enabled,
    bold: wrap('\x1b[1m', enabled),
    dim: wrap('\x1b[2m', enabled),
    red: wrap('\x1b[31m', enabled),
    brightRed: wrap('\x1b[91m', enabled),
    yellow: wrap('\x1b[33m', enabled),
    cyan: wrap('\x1b[36m', enabled),
    green: wrap('\x1b[32m', enabled),
    gray: wrap('\x1b[90m', enabled),
    magenta: wrap('\x1b[35m', enabled),
    bgRedWhite: wrap('\x1b[41m\x1b[97m\x1b[1m', enabled),
    bgYellowBlack: wrap('\x1b[43m\x1b[30m\x1b[1m', enabled),
    bgCyanBlack: wrap('\x1b[46m\x1b[30m\x1b[1m', enabled),
  };
}
