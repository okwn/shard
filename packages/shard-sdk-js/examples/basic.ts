import { createSDK } from '../src/index.js';

async function main() {
  const sdk = createSDK({
    apiKey: process.env.SHARD_API_KEY,
    orgId: process.env.SHARD_ORG_ID,
  });

  const orgs = await sdk.organizations.list();
  console.log('Organizations:', orgs);

  if (orgs.length === 0) {
    console.log('No organizations found');
    return;
  }

  sdk.withOrgId(orgs[0].id);
  const projects = await sdk.projects.list(orgs[0].id);
  console.log('Projects:', projects);

  if (projects.length === 0) return;

  const project = projects[0];
  const envs = await sdk.environments.list(orgs[0].id, project.id);
  console.log('Environments:', envs);

  if (envs.length === 0) return;

  const env = envs[0];
  const { secrets } = await sdk.secrets.list(orgs[0].id, {
    environmentId: env.id,
    limit: 10,
  });
  console.log('Secrets:', secrets);

  for (const secret of secrets) {
    const revealed = await sdk.secrets.reveal(orgs[0].id, secret.id);
    console.log(`Secret ${secret.name}:`, revealed.value);
  }
}

main().catch(console.error);
