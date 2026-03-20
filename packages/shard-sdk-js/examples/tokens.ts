import { createSDK } from '../src/index.js';

async function main() {
  const sdk = createSDK({
    apiKey: process.env.SHARD_API_KEY,
    orgId: process.env.SHARD_ORG_ID,
  });

  const token = await sdk.tokens.createServiceToken(process.env.SHARD_ORG_ID!, {
    name: 'ci-deploy-token',
    expiresAt: '2025-12-31T23:59:59Z',
  });
  console.log('Created service token:', token.id);
  console.log('Token prefix:', token.prefix);

  const tokens = await sdk.tokens.listServiceTokens(process.env.SHARD_ORG_ID!);
  console.log('Service tokens:', tokens);

  if (tokens.length > 0) {
    await sdk.tokens.revoke(process.env.SHARD_ORG_ID!, tokens[0].id);
    console.log('Revoked token:', tokens[0].id);
  }
}

main().catch(console.error);
