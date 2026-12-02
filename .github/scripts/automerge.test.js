'use strict';
// Scenario tests for automerge.js against a stubbed GitHub API. No network.
//
//   GITHUB_REPOSITORY=use-assay/Assay node .github/scripts/automerge.test.js
//
// Each scenario builds one open PR, runs the bot once, and checks whether it
// attempted the merge (and, where relevant, what it told the contributor).

const automerge = require('./automerge.js');

const REQUIRED = ['Go', 'golangci-lint', 'Soroban contract', 'Merge gate'];
const GREEN = REQUIRED.map((name, i) => ({ id: i + 1, name, status: 'completed', conclusion: 'success', html_url: 'u' }));
const SCAN_OK = [{ context: 'Malware scan', state: 'success' }];
const withCheck = (name, patch) => GREEN.map((c) => (c.name === name ? { ...c, ...patch } : c));

async function run(name, o = {}) {
  const merges = [];
  let comment = '';
  const pr = {
    number: 1, draft: false, title: 'T', body: '', user: { login: 'dev' }, head: { sha: 'abc1234' }, base: { ref: 'main' },
    labels: (o.labels || []).map((n) => ({ name: n })),
    mergeable: o.mergeable ?? true, mergeable_state: o.state ?? 'clean',
  };
  const data = {
    list: [pr], files: [{ filename: o.file ?? 'docs/x.md' }], runs: [], comments: [],
    checks: o.checks ?? GREEN, reviews: o.reviews ?? [],
  };
  const rest = {
    pulls: {
      list: 'list', listFiles: 'files', listReviews: 'reviews',
      get: async () => ({ data: pr }),
      merge: async (a) => {
        merges.push(a.sha);
        if (o.mergeRejects) throw new Error('Repository rule violations found');
        return {};
      },
    },
    checks: { listForRef: 'checks' },
    actions: { listWorkflowRunsForRepo: 'runs' },
    repos: { getCombinedStatusForRef: async () => ({ data: { statuses: o.statuses ?? SCAN_OK } }) },
    issues: {
      listComments: 'comments',
      createComment: async (a) => { comment = a.body; },
      updateComment: async (a) => { comment = a.body; },
      addLabels: async () => {}, removeLabel: async () => {},
    },
  };
  const github = {
    rest,
    paginate: async (fn) => data[fn],
    request: async () => ({
      data: [{ type: 'required_status_checks', parameters: { required_status_checks: [...REQUIRED, 'Malware scan'].map((context) => ({ context })) } }],
    }),
  };
  const core = { info() {}, warning: (m) => console.log('   warn:', m) };
  const context = { repo: { owner: 'o', repo: 'r' }, eventName: 'schedule', payload: { repository: { default_branch: 'main' } } };

  await automerge({ github, core, context });

  const merged = merges.length > 0;
  let ok = merged === !!o.expectMerge;
  if (o.expectComment && !comment.includes(o.expectComment)) ok = false;
  console.log(ok ? 'ok  ' : 'FAIL', name);
  if (!ok) { console.log('     merged:', merged, '| comment:', comment.slice(0, 200).replace(/\n/g, ' ')); process.exitCode = 1; }
}

const review = (user, state) => ({ user: { login: user }, state });

(async () => {
  // Merges
  await run('clean PR merges', { expectMerge: true });
  await run('clean PR touching the severity model merges (no path hold)', { file: 'internal/mechanics/severity.go', expectMerge: true });
  await run('clean PR touching Cargo.lock merges', { file: 'assay-contracts/Cargo.lock', expectMerge: true });
  await run('unstable (only non-required checks failing) merges', { state: 'unstable', expectMerge: true });
  await run('changes requested, then approved by the same reviewer, merges', {
    reviews: [review('r', 'CHANGES_REQUESTED'), review('r', 'APPROVED')], expectMerge: true,
  });

  // `blocked` is viewer-dependent, so the merge is attempted and GitHub decides.
  await run('GitHub says blocked but required checks are green: merge attempted', { state: 'blocked', expectMerge: true });
  await run('...and if GitHub refuses, the reason is reported', {
    state: 'blocked', mergeRejects: true, expectMerge: true, expectComment: 'Repository rule violations',
  });

  // Never merges
  await run('merge conflicts', { state: 'dirty', mergeable: false, expectComment: 'Merge conflicts' });
  await run('branch behind', { state: 'behind', expectComment: 'behind' });
  await run('GitHub still computing', { state: 'unknown' });
  await run('required check failed', { checks: withCheck('Go', { conclusion: 'failure' }), state: 'blocked', expectComment: 'CI check `Go` failed' });
  await run('required check still running', { checks: withCheck('Go', { status: 'in_progress' }), state: 'blocked' });
  await run('required check missing', { checks: GREEN.slice(1), state: 'blocked' });
  await run('malware scan failed', { statuses: [{ context: 'Malware scan', state: 'failure' }], expectComment: 'malware scan flagged' });
  await run('malware scan errored (fail closed)', { statuses: [{ context: 'Malware scan', state: 'error' }], expectComment: 'could not complete' });
  await run('malware scan not reported yet', { statuses: [] });
  await run('malware failure is not overridden by a maintainer approval', {
    statuses: [{ context: 'Malware scan', state: 'failure' }], reviews: [review('maint', 'APPROVED')],
  });
  await run('security-hold label', { labels: ['security-hold'], expectComment: 'security-hold' });
  await run('no-automerge label', { labels: ['no-automerge'] });
  await run('changes requested', { reviews: [review('r', 'CHANGES_REQUESTED')], expectComment: 'Changes requested' });
})();
