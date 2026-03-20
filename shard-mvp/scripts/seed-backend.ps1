param(
  [switch]$Docker
)

if ($Docker) {
  docker compose exec -T backend shard-seed
  exit $LASTEXITCODE
}

$goCommand = Get-Command go -ErrorAction SilentlyContinue
if ($null -eq $goCommand) {
  Write-Error "Go is not installed. Use -Docker with a running compose stack, or install Go and retry."
  exit 1
}

Push-Location $PSScriptRoot\..
try {
  go run ./backend/cmd/seed
  $exitCode = $LASTEXITCODE
} finally {
  Pop-Location
}

exit $exitCode
