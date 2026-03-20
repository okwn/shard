param(
  [string]$DatabaseUrl = "postgres://shard:shard_dev_password@localhost:5432/shard?sslmode=disable"
)

$env:SHARD_DATABASE_URL = $DatabaseUrl
go run ./backend/cmd/migrate
