// OWNER: worker C.
import { generateKeys } from '../../identity/keys.js';

export async function run(args: string[]): Promise<void> {
  const subcommand = args[0];

  if (subcommand === 'generate') {
    const force = args.includes('--force');
    try {
      generateKeys(process.cwd(), { force });
      console.log('Keys generated in .archrig/keys/');
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else {
    console.error('Usage: archrig keys generate [--force]');
    process.exit(1);
  }
}
