# AtlaSent deploy gate (draft)

> **Not ready to use.** This is a draft for review, for AtlaSent's next platform, which isn't open to customers yet. Use the [Action at the root of this repository](../README.md). This folder doesn't change it.

Put this step before a deploy. The job continues only if AtlaSent issues a permit for this exact commit and environment, and the permit has been verified.

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    permissions:
      contents: read
      id-token: write # Lets AtlaSent check which workflow is asking
    steps:
      - uses: actions/checkout@v4
      - id: gate
        uses: AtlaSent/atlasent-action/deploy-gate@<full commit SHA>
        with:
          url: ${{ vars.ATLASENT_URL }}
          key: ${{ secrets.ATLASENT_KEY }}
          environment: production
      - run: ./scripts/deploy.sh
```

Keep the gate and the deploy in the same job. A permit works once, and the gate has already used it when the next step starts.

## What it does

1. Asks AtlaSent about this repository, commit and environment, and the reviewed plan if you give one.
2. If a person has to approve, waits for up to `wait-seconds`, and says on the job's summary page who it's waiting for.
3. Verifies the permit against the same request, which uses it up.
4. Lets the job continue.

**Anything else fails the job:** a stop, a rejection, no answer in time, an error, a redirect, or a permit that doesn't match. There's no setting that skips the check.

## Inputs

| Input | Default | What it is |
|---|---|---|
| `url` | Required | Your AtlaSent address. It must be `https` |
| `key` | Required | An API key for this repository. Keep it in a secret |
| `environment` | `production` | Where this deploys |
| `plan-sha256` | None | The SHA-256 of the reviewed deployment plan, when the job applies a saved plan |
| `wait-seconds` | `1800` | How long to wait for approval |

## Outputs

| Output | What it is |
|---|---|
| `permit-id` | The verified permit's ID, which is safe to log |
| `decision-id` | The decision it was issued for |
| `plan-sha256` | The approved plan's digest, when you gave one. Check the plan against it just before deploying |

## What it can't do

It checks the request, not what your deploy step then does. AtlaSent can't see that step. If you deploy a saved plan or an artifact, check its digest just before you use it.

It needs Node.js 20 or later on the runner, which GitHub's own runners have.
