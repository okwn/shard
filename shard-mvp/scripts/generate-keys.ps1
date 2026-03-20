function New-Base64Key {
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
  return [Convert]::ToBase64String($bytes)
}

$encryptionKey = New-Base64Key
$jwtKey = New-Base64Key

Write-Host "SHARD_ENCRYPTION_KEY_B64=$encryptionKey"
Write-Host "SHARD_JWT_SIGNING_KEY_B64=$jwtKey"
