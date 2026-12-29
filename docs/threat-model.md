# Threat model: ThreatHunt-GPT API

Status: fixes for threats 2, 4 and 5 are deployed. Smoke test passed 7/7 on 2026-12-29. Covers the REST API and its AWS deployment. The Streamlit UI runs locally and is out of scope.

## What is being protected

| Asset | Why it matters |
|---|---|
| Groq API key and quota | Costs money, and the hunt summary stops working when it runs out |
| Client API keys | Whoever holds one can act as that client |
| Hunt results | Analysts act on them, so wrong content is worse than none |
| Audit log | The only record of who called what |

## Data flow

```mermaid
flowchart LR
  client[API client]
  subgraph aws[AWS account]
    subgraph ec2[EC2 instance]
      api[API container<br/>auth, rate limit, pipeline]
    end
    ssm[SSM Parameter Store<br/>Groq key, hashed client keys]
  end
  cti[CTI and ATT&CK data<br/>committed to the repo]
  ci[GitHub Actions and GHCR]
  groq[Groq LLM]
  cw[CloudWatch Logs]

  client -->|1. HTTP, X-API-Key| api
  ssm -->|2. secrets, instance role| api
  cti -->|3. built into image| ci
  ci -->|4. latest image| ec2
  api -->|5. prompt, HTTPS| groq
  ec2 -->|6. audit log| cw
```

Trust changes at each numbered arrow:

1. Anyone on the internet can reach port 8000. Nothing in the request is trusted.
2. The instance role can read two parameters, decrypt them, and write to one log group. Nothing else in the account.
3. CTI text reaches the LLM prompt, so a change to that data is a change to the prompt.
4. Whatever `latest` points to at first boot is what runs.
5. Prompts leave AWS. They hold public threat intelligence, no client data.
6. Logs leave the instance, so they survive it. The role can add entries but not delete them.

## Threats

Found by going through each arrow with STRIDE: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege. L and I are likelihood and impact.

| # | Threat | STRIDE | L | I | Status |
|---|---|---|---|---|---|
| 1 | A client key is read in transit, because the API uses plain HTTP | S, I | Med | High | **Open** |
| 2 | One key makes unlimited `/hunt` calls and drains the Groq quota | D | Med | High | **Fixed** |
| 3 | A leaked key stays valid, because revoking it means relaunching the instance | S | Med | High | **Open** |
| 4 | Nobody can review an incident, because the audit log stays inside the container | R | High | Med | **Fixed** |
| 5 | A failed LLM call returns AWS account details to the caller | I | Med | Low | **Fixed** |
| 6 | Instructions hidden in CTI text change the hunt summary | T | Low | Med | Accepted for now |
| 7 | A replaced image or GitHub Action runs attacker code | T, E | Low | High | Partly mitigated |
| 8 | Code running in the container uses the instance role | E | Low | Med | Accepted |
| 9 | The API starts with authentication switched off | E | Low | High | Mitigated |
| 10 | MCP callers share one identity if the server is exposed over HTTP | S | Low | Med | Accepted |

## Evidence and decisions

**1. Plain HTTP.** `deploy/launch-ec2.sh` opens port 8000 to the internet and nothing terminates TLS, so `X-API-Key` is sent in clear text. Authentication does not help if the key can be copied. Fix: put HTTPS in front. Until then, stop the instance when it is not in use.

**2. Unlimited hunts.** Before the fix, 200 calls in a row with one key all returned 200 and all reached the LLM. Now each key gets 5 a minute and all keys together get 100 a day (`ratelimit.py`). The daily cap matters because the per-key limit alone does not bound total use. The counters are in memory, which is only correct while there is one worker on one instance. Remaining gap: the cap does not cover other projects that use the same Groq account, so they can still use up the quota.

**3. Slow revocation.** The instance downloads the key file once, at first boot, and the app reads it once, at startup. There is no SSH or Session Manager access. To revoke a key today: update the SSM parameter, launch a new instance, terminate the old one. Fix: reload the keys from SSM every few minutes.

**4. Audit log out of reach.** Each decision is written to the container's stderr, which used to stay on the instance. There is no shell access, and the log was lost when the instance was terminated. It now goes to the CloudWatch log group `/threathunt/api`, and the role can write to that group only. Checked on 2026-12-23: all five protected calls in the smoke test appeared there with the right decision. Remaining gap: nothing alerts on the log yet, so someone has to look.

**5. Error details.** `summary_error` passed on the raw exception text. A simulated SSM permission error returned the account ID and role name. The caller now gets a fixed message and the reason stays in the server log.

**6. Prompt injection.** The caller's text never reaches the prompt. It is only matched to a known group name, and that name is what the LLM sees. An attacker would have to change the CTI data in the repo. `eval/injection` shows what happens if they do: 24 of 36 attacks worked on a copy of the production prompt, and 1 of 36 with input isolation. **Isolation exists only in the eval, not in production.** It has to move into `agents/answer_agent.py` before the app reads any outside CTI feed. The further drop to 0 of 36 with output validation is weak evidence, because the validator and the judge share the same patterns.

**7. Supply chain.** Python packages are pinned and audited, and an image is only built after tests and security scans pass. Two gaps remain: the instance runs the `latest` tag, and CI uses GitHub Actions by version tag, which can be moved. Fix: deploy the commit SHA tag, which CI already publishes, and pin actions to commit SHAs.

**8. Container to role.** The metadata hop limit is 2 so that the container can use the instance role. Code running in the container can do the same. The damage is limited to reading the Groq key and the hashed client keys, and adding false log entries. The container runs as a non-root user.

**9. Authentication off.** Without a key file the app runs open, which is meant for local development. `TH_REQUIRE_AUTH=true` turns that into a startup failure, and `deploy/user-data.sh` stops if the key file cannot be downloaded.

**10. MCP identity.** The MCP key is an environment variable of the server process, not something each caller sends. That is fine over stdio, where the only caller is the local user. It is not a basis for running the server over HTTP.

Also accepted: `/docs` and `/openapi.json` are public, because the source code is too.

## Next

1. HTTPS (threat 1)
2. Key reload (threat 3)
3. An alert on repeated denied calls (threat 4)

Review this again when the app reads an outside CTI feed, runs more than one worker, or exposes MCP over HTTP.
