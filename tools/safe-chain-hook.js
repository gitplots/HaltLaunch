// HaltLaunch - Claude Code PreToolUse hook.
//
// Claude Code's Bash and PowerShell tools do not load the shell profile, so the
// Aikido Safe Chain wrappers are not active there. This hook refuses bare
// npm / npx / pnpm / yarn / pip / pip3 / uv / uvx commands (and python -m pip) that download packages and
// tells Claude to rerun them through Safe Chain. It blocks nothing else, reads
// only the hook input on stdin, writes nothing to disk and makes no network calls.
// If anything goes wrong it allows the command (it must never break a session).
'use strict';

const TOOLS = ['npm', 'npx', 'pnpm', 'yarn', 'pip', 'pip3', 'uv', 'uvx'];
// python -m pip ..., python3 -m pip ..., py -m pip ...
const PYTHON = /^(python(\d+(\.\d+)?)?|py)$/;

// Options that take a value, so the value is not mistaken for the subcommand.
const VALUE_FLAGS = [
  '--prefix', '-C', '--cwd', '--dir', '--registry', '--userconfig', '--globalconfig',
  '-w', '--workspace', '--filter', '--python', '--directory', '--project',
  '--cache', '--cache-dir', '--config-file', '--loglevel', '-p', '--package'
];

const NPM_INSTALL = [
  'install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall',
  'add', 'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean',
  'install-test', 'it', 'install-ci-test', 'cit',
  'update', 'up', 'upgrade', 'udpate', 'exec', 'x', 'create'
];
const PNPM_INSTALL = ['install', 'i', 'add', 'update', 'up', 'upgrade', 'dlx', 'create', 'exec-dlx'];
const YARN_INSTALL = ['install', 'add', 'up', 'upgrade', 'dlx', 'create'];
const PIP_INSTALL = ['install', 'download', 'wheel'];

// Words that only wrap another command.
const WRAPPERS = ['sudo', 'command', 'exec', 'time', 'env', 'call', 'start', '&', '.'];
const SHELLS = ['bash', 'sh', 'cmd', 'powershell', 'pwsh'];
const SHELL_COMMAND_FLAGS = ['-c', '-lc', '-ic', '/c', '/k', '-command'];

// Split a command line into simple commands, each a list of words.
// Quotes are respected, so text inside a quoted string is never split.
function splitCommands(text) {
  const commands = [];
  let words = [];
  let word = '';
  let hasWord = false;
  let quote = null;
  const endWord = () => { if (hasWord) { words.push(word); } word = ''; hasWord = false; };
  const endCommand = () => { endWord(); if (words.length) { commands.push(words); } words = []; };

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) { quote = null; }
      else if (c === '\\' && quote === '"' && i + 1 < text.length && '"\\$`'.includes(text[i + 1])) { word += text[++i]; }
      else { word += c; }
      continue;
    }
    if (c === '"' || c === "'") { quote = c; hasWord = true; continue; }
    if (c === ' ' || c === '\t') { endWord(); continue; }
    if (c === '\n' || c === '\r' || c === ';' || c === '|' || c === '(' || c === ')' ||
        c === '{' || c === '}' || c === '`') { endCommand(); continue; }
    if (c === '&') {
      // "&&" and a trailing "&" separate commands; a leading "&" is the PowerShell call operator.
      if (text[i + 1] === '&' || hasWord || words.length) { endCommand(); if (text[i + 1] === '&') { i++; } }
      continue;
    }
    if (c === '$' && text[i + 1] === '(') { endCommand(); i++; continue; }
    word += c;
    hasWord = true;
  }
  endCommand();
  return commands;
}

// "C:\x\npm.cmd" -> "npm"
function toolName(word) {
  const base = word.split(/[\\/]/).pop().toLowerCase();
  return base.replace(/\.(cmd|exe|bat|ps1)$/, '');
}

// First words that are not options (skipping the values of known options).
function positionals(words) {
  const result = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w.startsWith('-')) {
      if (VALUE_FLAGS.includes(w) && !w.includes('=')) { i++; }
      continue;
    }
    result.push(w.toLowerCase());
  }
  return result;
}

// Is this "tool + arguments" a command that downloads packages?
function isInstallCommand(tool, args) {
  const pos = positionals(args);
  const sub = pos[0];
  switch (tool) {
    case 'npm':
      if (NPM_INSTALL.includes(sub)) { return true; }
      // "npm init <initializer>" downloads create-<initializer>; plain "npm init" does not.
      return (sub === 'init' || sub === 'innit') && pos.length > 1;
    case 'npx':
      return pos.length > 0;
    case 'pnpm':
      return PNPM_INSTALL.includes(sub);
    case 'yarn':
      // "yarn" with no subcommand is "yarn install".
      if (pos.length === 0) { return !args.some(a => /^(-v|--version|-h|--help)$/i.test(a)); }
      if (sub === 'global') { return ['add', 'upgrade'].includes(pos[1]); }
      return YARN_INSTALL.includes(sub);
    case 'pip':
    case 'pip3':
      return PIP_INSTALL.includes(sub);
    case 'uvx':
      // uvx <package> downloads and runs it.
      return pos.length > 0;
    case 'uv':
      if (sub === 'pip') { return ['install', 'sync'].includes(pos[1]); }
      if (sub === 'tool') { return ['install', 'run', 'upgrade'].includes(pos[1]); }
      return ['add', 'sync'].includes(sub);
    default:
      return false;
  }
}

// Returns { tool, command } for the first bare install-type command, or null.
function findBareInstall(text, depth) {
  if (typeof text !== 'string' || (depth || 0) > 3) { return null; }
  for (const words of splitCommands(text)) {
    let i = 0;
    // Skip "VAR=value" prefixes and wrapper words.
    while (i < words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]) || WRAPPERS.includes(words[i].toLowerCase()))) { i++; }
    if (i >= words.length) { continue; }
    const tool = toolName(words[i]);
    const args = words.slice(i + 1);

    if (TOOLS.includes(tool) && isInstallCommand(tool, args)) {
      return { tool: tool, command: [tool].concat(args).join(' ') };
    }
    if (PYTHON.test(tool)) {
      const m = args.findIndex(a => a === '-m');
      if (m >= 0 && args[m + 1] && args[m + 1].toLowerCase() === 'pip' && isInstallCommand('pip', args.slice(m + 2))) {
        return { tool: 'pip', viaPython: true, command: [tool].concat(args).join(' ') };
      }
    }
    // bash -c "npm install x", cmd /c npm install x, powershell -Command "..."
    if (SHELLS.includes(tool)) {
      const at = args.findIndex(a => SHELL_COMMAND_FLAGS.includes(a.toLowerCase()));
      if (at >= 0 && at + 1 < args.length) {
        const inner = findBareInstall(args.slice(at + 1).join(' '), (depth || 0) + 1);
        if (inner) { return inner; }
      }
    }
  }
  return null;
}

function denyMessage(hit) {
  const wrapper = 'aikido-' + hit.tool;
  if (hit.viaPython) {
    return 'Blocked by the HaltLaunch hook: "' + hit.command + '" would download packages without ' +
      'Aikido Safe Chain, because Claude Code\'s shells do not load the Safe Chain shell integration. ' +
      'Rerun it through Safe Chain as pip: replace the "python -m pip" part with "safe-chain pip" ' +
      '(safe-chain pip install ...) or "aikido-pip" (aikido-pip install ...). If the command was aimed at ' +
      'a particular interpreter or virtual environment, keep that by adding pip\'s --python option: ' +
      'safe-chain pip --python <path to that python> install ... Nothing else is blocked by this hook.';
  }
  return 'Blocked by the HaltLaunch hook: "' + hit.command + '" would download packages without ' +
    'Aikido Safe Chain, because Claude Code\'s shells do not load the Safe Chain shell integration. ' +
    'Rerun the same command through Safe Chain: put "safe-chain " in front of it ' +
    '(safe-chain ' + hit.tool + ' ...) or use the ' + wrapper + ' wrapper (' + wrapper + ' ...). ' +
    'Keep all other arguments the same. Nothing else is blocked by this hook.';
}

function main() {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => { raw += chunk; });
  process.stdin.on('end', () => {
    try {
      const input = JSON.parse(raw.replace(/^\uFEFF/, ''));
      if (input.tool_name !== 'Bash' && input.tool_name !== 'PowerShell') { return; }
      const hit = findBareInstall(input.tool_input && input.tool_input.command, 0);
      if (!hit) { return; }
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: denyMessage(hit)
        }
      }));
    } catch (e) {
      // Allow on any error.
    }
  });
}

if (require.main === module) { main(); }
module.exports = { findBareInstall: findBareInstall, splitCommands: splitCommands };
