Copy-Item .env.example .env -Force
Copy-Item backend/.env.example backend/.env -Force
Copy-Item frontend/.env.example frontend/.env -Force

Write-Host "Environment files copied. Run scripts/generate-keys.ps1 and place the values in backend/.env."
