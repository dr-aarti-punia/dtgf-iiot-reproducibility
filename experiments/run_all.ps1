# Runs all experiment steps with one run id. Start it from the system root folder:
#   powershell -ExecutionPolicy Bypass -File .\experiments\run_all.ps1
param(
  [string]$RunId = ("run_" + (Get-Date -Format "yyyyMMdd_HHmm")),
  [string]$LedgerMode = "mock",
  [int]$Reps = 10,
  # connector runs on the host, port 8005,
  # not as the dtgf-blockchain-connector container
  [switch]$HostConnector
)
$env:LEDGER_MODE = $LedgerMode
if ($HostConnector) {
  $env:EXP_LEDGER_URL = "http://host.docker.internal:8005"
  $env:BLOCKCHAIN_CONNECTOR_URL = "http://host.docker.internal:8005"
  $env:EXP_C_LEDGER = "none"   # "" would delete the variable
  docker stop dtgf-blockchain-connector 2>$null | Out-Null   # frees port 8005
  # restart with the new connector URL
  & docker compose -f docker-compose.yml -f docker-compose.experiments.yml up -d --no-deps governance-engine audit-service
  try { $h = Invoke-RestMethod http://localhost:8005/health -TimeoutSec 5; Write-Host ("Host connector: " + ($h | ConvertTo-Json -Compress -Depth 5)) }
  catch { Write-Host "Host connector on :8005 not reachable. Start it first (services/blockchain-connector: npm run start:dev)." -ForegroundColor Red; exit 1 }
}
$env:EXP_REPETITIONS = "$Reps"
$dc = @("compose", "-f", "docker-compose.yml", "-f", "docker-compose.experiments.yml", "--profile", "experiments")
$steps = @(
  @("preflight", "--apply-migrations"),
  @("vectors"),
  @("closed-loop"),
  @("lifecycle", "--reps", "3"),
  @("baselines"),
  @("calibration"),
  @("load", "--levels", "1,2,5,10,20,40", "--reps", "3", "--duration", "30"),
  @("faults", "--reps", "3", "--outage", "20"),
  @("report")
)
foreach ($s in $steps) {
  Write-Host "`n===== $($s -join ' ') (run $RunId) =====" -ForegroundColor Cyan
  & docker @dc run --rm exp-runner @s --run $RunId
  if ($LASTEXITCODE -ne 0) { Write-Host "Step failed: $($s -join ' '). Fix it, then re-run only the remaining steps with -RunId $RunId." -ForegroundColor Red; exit 1 }
}
Write-Host "`nDone. Open experiments\results\$RunId\REPORT.md" -ForegroundColor Green
