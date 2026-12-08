const { spawnSync } = require('node:child_process');
const net = require('node:net');
const path = require('node:path');

require('dotenv').config({ path: path.join(__dirname, '.env') });

const MONGO_SERVICE = 'MongoDB';
const WINDOWS_SERVICE_TIMEOUT_MS = 120000;

function getLocalMongoAddress(uri) {
  if (!uri) return null;

  try {
    const parsed = new URL(uri);
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost') return null;
    return { host, port: Number(parsed.port || 27017) };
  } catch {
    return null;
  }
}

function canConnect(host, port) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    const finish = (connected) => {
      socket.destroy();
      resolve(connected);
    };

    socket.setTimeout(1000);
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.once('timeout', () => finish(false));
    socket.connect(port, host);
  });
}

async function waitForMongo(host, port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await canConnect(host, port)) return true;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return false;
}

function runPowerShell(script, options = {}) {
  const result = spawnSync('powershell.exe', ['-NoProfile', '-Command', script], {
    encoding: 'utf8',
    stdio: options.inherit ? 'inherit' : 'pipe',
    windowsHide: false,
  });

  if (result.error) throw result.error;
  return result;
}

function getMongoServiceState() {
  const result = runPowerShell(
    `try { (Get-Service -Name '${MONGO_SERVICE}' -ErrorAction Stop).Status } catch { exit 1 }`,
  );
  if (result.status !== 0) {
    throw new Error(`The Windows '${MONGO_SERVICE}' service was not found.`);
  }
  return result.stdout.trim();
}

function startMongoElevated(host, port) {
  const elevatedScript = [
    "$ErrorActionPreference = 'Stop'",
    "$controlPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control'",
    "$currentTimeout = (Get-ItemProperty -Path $controlPath -Name ServicesPipeTimeout -ErrorAction SilentlyContinue).ServicesPipeTimeout",
    `if ($currentTimeout -lt ${WINDOWS_SERVICE_TIMEOUT_MS}) { New-ItemProperty -Path $controlPath -Name ServicesPipeTimeout -PropertyType DWord -Value ${WINDOWS_SERVICE_TIMEOUT_MS} -Force | Out-Null }`,
    `$service = Get-Service -Name '${MONGO_SERVICE}' -ErrorAction Stop`,
    "if ($service.Status -ne 'Running') { try { Start-Service -Name $service.Name -ErrorAction Stop } catch { } }",
    `$deadline = (Get-Date).AddSeconds(30)`,
    `while ((Get-Date) -lt $deadline) { if (Test-NetConnection -ComputerName '${host}' -Port ${port} -InformationLevel Quiet -WarningAction SilentlyContinue) { exit 0 }; Start-Sleep -Seconds 1 }`,
    `$service = Get-CimInstance Win32_Service -Filter "Name='${MONGO_SERVICE}'"`,
    "if ($service.State -ne 'Stopped') { throw \"MongoDB service is still $($service.State); refusing to launch a second database process.\" }",
    "$exeMatch = [regex]::Match($service.PathName, '^\"(?<exe>[^\"]+\\.exe)\"')",
    "$configMatch = [regex]::Match($service.PathName, '--config\\s+\"(?<config>[^\"]+)\"')",
    "if (-not $exeMatch.Success -or -not $configMatch.Success) { throw 'Could not read the MongoDB executable and config path from the Windows service.' }",
    "Start-Process -FilePath $exeMatch.Groups['exe'].Value -ArgumentList ('--config \"{0}\"' -f $configMatch.Groups['config'].Value) -WindowStyle Hidden",
    'exit 0',
  ].join('\n');
  const encodedScript = Buffer.from(elevatedScript, 'utf16le').toString('base64');
  const outerScript = `$process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoProfile -EncodedCommand ${encodedScript}'; exit $process.ExitCode`;
  const result = runPowerShell(outerScript, { inherit: true });

  if (result.status !== 0) {
    throw new Error('Windows could not start MongoDB. Approve the administrator prompt and check the MongoDB log if startup still fails.');
  }
}

async function ensureLocalMongo() {
  const address = getLocalMongoAddress(process.env.MONGODB_URI);
  if (process.platform !== 'win32' || !address) return;
  if (await canConnect(address.host, address.port)) return;

  const state = getMongoServiceState();
  if (state === 'Running') {
    if (await waitForMongo(address.host, address.port, 60000)) return;
    throw new Error(`MongoDB service is running, but ${address.host}:${address.port} is not accepting connections. Check the MongoDB log.`);
  }

  startMongoElevated(address.host, address.port);
  if (!await waitForMongo(address.host, address.port, 60000)) {
    throw new Error(`MongoDB did not become available at ${address.host}:${address.port}. Check the MongoDB log.`);
  }
}

ensureLocalMongo()
  .then(() => require('./index'))
  .catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
