# AEGIS - train, compare and export every model on this PC (GPU + all CPU cores).
#
#   powershell -ExecutionPolicy Bypass -File scripts\train_all.ps1            # everything
#   powershell -ExecutionPolicy Bypass -File scripts\train_all.ps1 -Phase A   # models the IDPS needs
#   powershell -ExecutionPolicy Bypass -File scripts\train_all.ps1 -Phase B   # robustness + benchmarks
#   powershell -ExecutionPolicy Bypass -File scripts\train_all.ps1 -Quick     # fast pipeline check
#
# Jobs run one after the other (two GPU jobs at once could exhaust the 4 GB of the RTX 3050).
# Each job writes reports/ml/<dataset>/ (tables, figures, report.md) and a log in logs/train/.
param([switch]$Quick, [ValidateSet("A", "B", "all")][string]$Phase = "all")

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"
$logs = Join-Path $root "logs\train"
New-Item -ItemType Directory -Force $logs | Out-Null
$p_small = if ($Quick) { "quick" } else { "full" }       # small datasets: biggest search budget
$p_big = if ($Quick) { "quick" } else { "standard" }     # millions of rows: standard budget
$tree_models = "decision_tree,random_forest,extra_trees,xgboost,lightgbm,mlp,logistic_regression"

$phaseA = @(
  # 1. HTTP plane: the model the IDPS gateway uses on every web request
  @{ name = "http_plane";   args = @("-m", "aegis", "ml", "study", "--dataset", "aegis_lab_http", "--profile", $p_small, "--export-plane", "http") },
  # 2. network plane: CIC-IDS2017 + CSE-CIC-IDS2018 (4 M training flows)
  @{ name = "network_plane"; args = @("-m", "aegis", "ml", "study", "--dataset", "cic_combined", "--profile", $p_big, "--export-plane", "network") },
  # 3. our own lab flows (live flow meter on loopback)
  @{ name = "lab_flows";     args = @("-m", "aegis", "ml", "study", "--dataset", "aegis_lab_flows", "--profile", $p_small) }
)
$phaseB = @(
  # 4. reliability across environments: public data -> our lab, 2017 <-> 2018
  @{ name = "cross_cic_to_lab";  args = @("-m", "aegis", "ml", "cross", "--train", "cic_combined", "--test", "aegis_lab_flows", "--models", $tree_models, "--profile", $p_big) },
  @{ name = "cross_2017_to_2018"; args = @("-m", "aegis", "ml", "cross", "--train", "cicids2017", "--test", "csecicids2018", "--models", $tree_models, "--profile", $p_big) },
  @{ name = "cross_2018_to_2017"; args = @("-m", "aegis", "ml", "cross", "--train", "csecicids2018", "--test", "cicids2017", "--models", $tree_models, "--profile", $p_big) },
  # 5. academic benchmark (comparison with published results)
  @{ name = "nsl_kdd";       args = @("-m", "aegis", "ml", "study", "--dataset", "nsl_kdd", "--profile", $p_small, "--export-plane", "benchmark") },
  # 6. per-dataset studies (tables for the report)
  @{ name = "cicids2017";    args = @("-m", "aegis", "ml", "study", "--dataset", "cicids2017", "--profile", $p_big) },
  @{ name = "csecicids2018"; args = @("-m", "aegis", "ml", "study", "--dataset", "csecicids2018", "--profile", $p_big) }
)
$jobs = switch ($Phase) { "A" { $phaseA } "B" { $phaseB } default { $phaseA + $phaseB } }

$summary = @()
foreach ($job in $jobs) {
  $log = Join-Path $logs ("{0}.log" -f $job.name)
  $t0 = Get-Date
  Write-Host ("[{0:HH:mm:ss}] START {1}" -f $t0, $job.name)
  & $py @($job.args) *> $log
  $code = $LASTEXITCODE
  $min = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
  Write-Host ("[{0:HH:mm:ss}] END   {1} (exit {2}, {3} min) -> {4}" -f (Get-Date), $job.name, $code, $min, $log)
  $summary += [pscustomobject]@{ job = $job.name; exit = $code; minutes = $min }
}
$summary | Format-Table -AutoSize | Out-String | Write-Host
$summary | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $logs ("summary_{0}.json" -f $Phase))
