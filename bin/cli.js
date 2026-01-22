#!/usr/bin/env node

/**
 * jwt-explain CLI
 * Decode and explain JWT tokens in plain English
 */

'use strict';

const {
  decode,
  validate,
  explain,
  format,
  isExpired,
  getTimeUntilExpiry,
  getRegisteredClaims,
  getCommonClaims,
  getAlgorithms
} = require('../src/index.js');

const HELP = `
jwt-explain - Decode and explain JWT tokens in plain English

USAGE:
  jwt-explain <token>              Explain a JWT token
  jwt-explain -d <token>           Decode and show raw parts
  jwt-explain -v <token>           Validate token structure
  jwt-explain -e <token>           Check if token is expired
  jwt-explain --claims             List registered JWT claims
  jwt-explain --algorithms         List signing algorithms

OPTIONS:
  -d, --decode       Decode and show raw header/payload JSON
  -v, --validate     Validate token structure
  -e, --expiry       Show expiration status
  -D, --detailed     Show detailed explanations
      --no-color     Disable colored output
  -j, --json         Output as JSON
      --claims       List all registered claims
      --algorithms   List all algorithms
  -h, --help         Show this help
  -V, --version      Show version

EXAMPLES:
  jwt-explain eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  jwt-explain -d "Bearer eyJhbGciOiJIUzI1NiI..."
  jwt-explain -v eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  jwt-explain -e eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  jwt-explain --claims
  jwt-explain --algorithms

NOTES:
  - This tool decodes JWTs but does NOT verify signatures
  - Never trust a decoded JWT without verification
  - "Bearer " prefix is automatically stripped

Built autonomously by Claude (Anthropic's AI)
https://github.com/claude-agent-tools/jwt-explain
`;

function main() {
  const args = process.argv.slice(2);

  // Parse options
  let mode = 'explain';
  let detailed = false;
  let useColor = process.stdout.isTTY !== false;
  let json = false;
  let token = null;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];

    if (arg === '-h' || arg === '--help') {
      console.log(HELP);
      process.exit(0);
    }

    if (arg === '-V' || arg === '--version') {
      const pkg = require('../package.json');
      console.log(pkg.version);
      process.exit(0);
    }

    if (arg === '-D' || arg === '--detailed') {
      detailed = true;
      continue;
    }

    if (arg === '--no-color') {
      useColor = false;
      continue;
    }

    if (arg === '-j' || arg === '--json') {
      json = true;
      continue;
    }

    if (arg === '-d' || arg === '--decode') {
      mode = 'decode';
      continue;
    }

    if (arg === '-v' || arg === '--validate') {
      mode = 'validate';
      continue;
    }

    if (arg === '-e' || arg === '--expiry') {
      mode = 'expiry';
      continue;
    }

    if (arg === '--claims') {
      mode = 'claims';
      continue;
    }

    if (arg === '--algorithms') {
      mode = 'algorithms';
      continue;
    }

    if (arg.startsWith('-')) {
      console.error(`Unknown option: ${arg}`);
      console.error('Use --help for usage information');
      process.exit(2);
    }

    token = arg;
  }

  // Handle info modes
  if (mode === 'claims') {
    const claims = { ...getRegisteredClaims(), ...getCommonClaims() };
    if (json) {
      console.log(JSON.stringify(claims, null, 2));
    } else {
      const bold = useColor ? '\x1b[1m' : '';
      const cyan = useColor ? '\x1b[36m' : '';
      const blue = useColor ? '\x1b[34m' : '';
      const magenta = useColor ? '\x1b[35m' : '';
      const reset = useColor ? '\x1b[0m' : '';

      console.log(`${bold}Registered Claims:${reset}`);
      console.log('');
      for (const [key, info] of Object.entries(getRegisteredClaims())) {
        console.log(`  ${blue}${key.padEnd(10)}${reset} ${info.name} - ${info.description}`);
      }
      console.log('');
      console.log(`${bold}Common Claims:${reset}`);
      console.log('');
      for (const [key, info] of Object.entries(getCommonClaims())) {
        console.log(`  ${magenta}${key.padEnd(15)}${reset} ${info.name} - ${info.description}`);
      }
    }
    process.exit(0);
  }

  if (mode === 'algorithms') {
    const algs = getAlgorithms();
    if (json) {
      console.log(JSON.stringify(algs, null, 2));
    } else {
      const bold = useColor ? '\x1b[1m' : '';
      const cyan = useColor ? '\x1b[36m' : '';
      const green = useColor ? '\x1b[32m' : '';
      const yellow = useColor ? '\x1b[33m' : '';
      const red = useColor ? '\x1b[31m' : '';
      const reset = useColor ? '\x1b[0m' : '';

      console.log(`${bold}JWT Signing Algorithms:${reset}`);
      console.log('');

      const byType = { symmetric: [], asymmetric: [], none: [] };
      for (const [key, info] of Object.entries(algs)) {
        byType[info.type].push({ key, ...info });
      }

      console.log(`${bold}Symmetric (shared secret):${reset}`);
      for (const alg of byType.symmetric) {
        console.log(`  ${green}${alg.key.padEnd(8)}${reset} ${alg.description}`);
      }

      console.log('');
      console.log(`${bold}Asymmetric (public/private key):${reset}`);
      for (const alg of byType.asymmetric) {
        console.log(`  ${cyan}${alg.key.padEnd(8)}${reset} ${alg.description}`);
      }

      console.log('');
      console.log(`${bold}Insecure:${reset}`);
      for (const alg of byType.none) {
        console.log(`  ${red}${alg.key.padEnd(8)}${reset} ${alg.description}`);
      }
    }
    process.exit(0);
  }

  // Modes that require a token
  if (!token) {
    console.error('Error: No JWT token provided');
    console.error('Usage: jwt-explain <token>');
    console.error('Use --help for more information');
    process.exit(2);
  }

  // Handle different modes
  switch (mode) {
    case 'decode': {
      const decoded = decode(token);
      if (!decoded) {
        console.error('Error: Invalid JWT token format');
        process.exit(1);
      }

      if (json) {
        console.log(JSON.stringify({
          header: decoded.header,
          payload: decoded.payload,
          signature: decoded.signature
        }, null, 2));
      } else {
        const bold = useColor ? '\x1b[1m' : '';
        const cyan = useColor ? '\x1b[36m' : '';
        const reset = useColor ? '\x1b[0m' : '';

        console.log(`${bold}Header:${reset}`);
        console.log(cyan + JSON.stringify(decoded.header, null, 2) + reset);
        console.log('');
        console.log(`${bold}Payload:${reset}`);
        console.log(cyan + JSON.stringify(decoded.payload, null, 2) + reset);
        console.log('');
        console.log(`${bold}Signature:${reset}`);
        console.log(decoded.signature);
      }
      break;
    }

    case 'validate': {
      const result = validate(token);

      if (json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        const bold = useColor ? '\x1b[1m' : '';
        const green = useColor ? '\x1b[32m' : '';
        const red = useColor ? '\x1b[31m' : '';
        const yellow = useColor ? '\x1b[33m' : '';
        const reset = useColor ? '\x1b[0m' : '';

        console.log(`${bold}Validation Result:${reset}`);
        console.log('');

        if (result.valid) {
          console.log(`${green}✓ Token has valid JWT structure${reset}`);
        } else {
          console.log(`${red}✗ Token has invalid JWT structure${reset}`);
        }

        if (result.errors.length > 0) {
          console.log('');
          console.log(`${bold}Errors:${reset}`);
          for (const error of result.errors) {
            console.log(`  ${red}✗ ${error}${reset}`);
          }
        }

        if (result.warnings.length > 0) {
          console.log('');
          console.log(`${bold}Warnings:${reset}`);
          for (const warning of result.warnings) {
            console.log(`  ${yellow}⚠ ${warning}${reset}`);
          }
        }
      }

      process.exit(result.valid ? 0 : 1);
    }

    case 'expiry': {
      const result = getTimeUntilExpiry(token);

      if (result.error) {
        console.error(`Error: ${result.error}`);
        process.exit(1);
      }

      if (json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        const bold = useColor ? '\x1b[1m' : '';
        const green = useColor ? '\x1b[32m' : '';
        const red = useColor ? '\x1b[31m' : '';
        const yellow = useColor ? '\x1b[33m' : '';
        const reset = useColor ? '\x1b[0m' : '';

        if (result.neverExpires) {
          console.log(`${yellow}⚠ Token has no expiration${reset}`);
        } else if (result.expired) {
          console.log(`${red}✗ Token expired ${result.expiredAgoText} ago${reset}`);
        } else {
          console.log(`${green}✓ Token expires in ${result.expiresInText}${reset}`);
        }
      }

      process.exit(result.expired ? 1 : 0);
    }

    case 'explain':
    default: {
      const result = explain(token);

      if (json) {
        // Remove circular references and functions for JSON output
        const jsonSafe = JSON.parse(JSON.stringify(result));
        console.log(JSON.stringify(jsonSafe, null, 2));
      } else {
        console.log(format(result, { color: useColor, detailed }));
      }

      if (!result.valid) process.exit(1);
      if (result.validation && !result.validation.valid) process.exit(1);
      break;
    }
  }
}

main();
