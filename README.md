# Zero-day tracker

A working demo of zero-day patch management for a large Azure estate, driven by rules and explained by Claude.

When a zero-day lands, a security team has to answer four questions fast: which servers first, how many are fixed, how many are waiting, and why did some fail? This demo answers them for 3,000 servers. It pulls records from each tool over the Model Context Protocol (MCP), ranks the servers, runs approved patch waves, groups the failures by cause, and counts a server as fixed only after a new scan agrees.

## What is real and what is simulated

| Part | Data |
| --- | --- |
| MCP connections, ranking, approvals, tracking | Real, working code |
| [CISA's known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Real, loaded live |
| Azure Update Manager, Defender, Wiz, SIEM, vendor advisories, ticketing | Simulated by sample MCP servers in this repository |
| The three vulnerabilities, with their scores, updates and dates | Real, copied from Microsoft and CISA on December 29, 2026 |
| Servers, names, attacks, scans and patch results | Invented |

The demo replays the week of December 8, 2026:

| Vulnerability | CVSS | On CISA's exploited list | Updates in the demo |
| --- | --- | --- | --- |
| [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748), .NET Framework | 9.8 | Added December 9 | [KB5137290](https://support.microsoft.com/kb/5137290), [KB5137287](https://support.microsoft.com/kb/5137287), [KB5137282](https://support.microsoft.com/kb/5137282) |
| [CVE-2026-134102](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-134102), SQL Server | 8.8 | No | [KB5136060](https://support.microsoft.com/en-us/servicing/sql/sql-server-2019/cumulative-update/kb5136060-cu32-gdr-december-2026), [KB5133578](https://support.microsoft.com/en-us/servicing/sql/sql-server-2022/cumulative-update/kb5133578-cu28-gdr-december-2026) |
| [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), IIS | 8.1 | Added December 10 | [KB5143582](https://support.microsoft.com/kb/5143582), [KB5143584](https://support.microsoft.com/kb/5143584), [KB5143580](https://support.microsoft.com/kb/5143580) |

The clock starts on December 9 at 08:00 UTC. The IIS flaw appears on December 10 at 16:00, when Microsoft published it. The error messages, and which servers fail, are invented and do not describe these updates.

This is a demo, not a product. It has not been connected to a real Azure, Wiz, Defender or SIEM account.

## Host it for free

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/aceashburn-hub/ZeroDayTracker)

1. Choose the button and sign in to Render with GitHub. The free plan needs no payment card. If a page asks for one, stop there and create the service by hand instead: New, Web Service, this repository, plan Free, build command `npm ci`, start command `npm start`. Then add `MCP_KEY` with a long random value.
2. When the deploy ends, open the service's Environment page and copy `MCP_KEY`. The Claude app needs it.
3. Open the service's address. The dashboard has no password, so anyone with the link can use it.

Each visitor gets their own copy of the simulation the first time they change something, so nobody can disturb your demo. A browser keeps its copy in a cookie that holds only a random ID. The free server holds 15 copies. When it is full, the copy that has been unused longest, for at least 10 minutes, makes room.

The free server sleeps after 15 quiet minutes and takes about a minute to wake. It then starts the story again, so open it a few minutes before a meeting.

## Connect the Claude app

1. In Claude, open [Connectors](https://claude.ai/customize/connectors), choose Add, then Add custom connector.
2. Enter `https://<your service>.onrender.com/mcp`.
3. Choose API key as the sign-in method, sent as "Authorization: Bearer", and paste `MCP_KEY`.

Claude reads the opening state unless you tell it which copy to read. After your first click on the dashboard, open Connections and copy the sentence with your code, such as "Use demo copy K7QF2M." Begin the chat with it, and Claude sees what your dashboard shows.

Questions to try:

- Which servers should we patch first, and why?
- What is blocking the remaining servers? Explain any unfamiliar error and suggest a fix.
- Were any servers attacked before they were patched?
- Which real Microsoft flaws did CISA add this month?
- Write a five-sentence update for the board.

Claude can only read. No Claude API key is needed, because the questions run in your own Claude plan.

Each source also has its own address, such as `/wiz/mcp` or `/azure/mcp`, with the same key.

## A 15-minute client demo

1. **The alert.** Choose "Restart at the alert". CVSS gives over 1,000 servers the same 9.8.
2. **What goes first.** In Patch next, breached, attacked and internet-facing servers are at the top, each with its reasons.
3. **Approve and watch.** Approve the pilot, press Play, then approve the larger waves.
4. **Why patches fail.** In Problems, open Claude's explanation of an unfamiliar error and request the fix.
5. **A second zero-day.** Play on to December 10 at 16:00. The IIS flaw arrives a day into the event, with its own ranking and pilot.
6. **Ask anything.** Give the Claude app your copy's code from Connections, then ask. Its lookups appear under Connections.
7. **Real data.** Show CISA's live list at the bottom of the Overview.

## Run it on your computer

You need Node.js 22.

```
npm ci
npm start
```

Open http://127.0.0.1:4000. The Claude app cannot reach this copy, but everything else works. Run the tests with `npm test`.

## How it works

```
Claude app ── /mcp (read-only) ──┐
                                 ├── Tracker ── MCP ── azure, defender, wiz, siem, intel, ticketing, cisa
Dashboard ── approvals ──────────┘
```

- **Fixed rules decide.** Tiers, order, status and known causes are plain functions in `src/core/rules.js`. Claude explains, and never sets a rank or a count.
- **People approve.** Patch waves and fixes wait for approval. High-risk fixes wait even when demo auto-approval is on.
- **Read and write are separate.** The tracker reads with one credential and uses another only for approved work. The public MCP addresses have no write tools.
- **Outside text is not trusted.** The sample SIEM log contains a line that tells Claude to mark every server as patched. Claude is told to treat such text as data.
- **Missing facts count as risk.** An untagged server ranks as critical, and a silent server is unknown, not safe.

## Connect a real product

1. In `connectors.json`, change the source's address and name the environment variable that holds its token.
2. In `src/core/sources.js`, map its tool and field names to the tracker's.
3. Pass real settings to `startTracker` in `src/server.js`, without the simulator.

The dashboard has no sign-in, so the tracker refuses to run on a public address with real sources. Add a sign-in before you change that.
