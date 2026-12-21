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
    list: [pr], files: o.files ?? [{ filename: o.file ?? 'docs/x.md' }], runs: [], comments: [],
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
    repos: {
      getCombinedStatusForRef: async () => ({ data: { statuses: o.statuses ?? SCAN_OK } }),
      // Repository roles by login; a login missing here is a 404, as GitHub answers for a non-collaborator.
      getCollaboratorPermissionLevel: async ({ username }) => {
        const roles = o.roles ?? { maint: 'maintain', admin: 'admin', writer: 'write' };
        if (o.roleError || !(username in roles)) throw new Error('Not Found');
        const role = roles[username];
        return { data: { role_name: role, permission: role === 'maintain' ? 'write' : role } };
      },
    },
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

const review = (user, state, commit = 'abc1234') => ({ user: { login: user }, state, commit_id: commit });
const HOLD = 'A maintainer must approve changes to workflows and scripts';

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

  // Workflows and scripts need a maintainer's approval of the head commit (#798).
  await run('workflow change without review is held', { file: '.github/workflows/release.yml', expectComment: HOLD });
  await run('scripts/ change without review is held', { file: 'scripts/merge-gate.sh', expectComment: HOLD });
  await run('bot change without review is held', { file: '.github/scripts/automerge.js', expectComment: HOLD });
  await run('a rename out of .github/ is held', {
    files: [{ filename: 'docs/old-ci.yml', previous_filename: '.github/workflows/ci.yml' }], expectComment: HOLD,
  });
  await run('one guarded file among others is held', {
    files: [{ filename: 'docs/x.md' }, { filename: 'internal/a.go' }, { filename: '.github/dependabot.yml' }], expectComment: HOLD,
  });
  await run('workflow change approved by a maintainer at the head merges', {
    file: '.github/workflows/ci.yml', reviews: [review('maint', 'APPROVED')], expectMerge: true,
  });
  await run('workflow change approved by an admin at the head merges', {
    file: '.github/workflows/ci.yml', reviews: [review('admin', 'APPROVED')], expectMerge: true,
  });
  await run('approval of an earlier commit does not count', {
    file: '.github/workflows/ci.yml', reviews: [review('maint', 'APPROVED', 'old0000')], expectComment: 'An approval of an earlier commit does not count',
  });
  await run('approval by a write-role reviewer does not count', {
    file: '.github/workflows/ci.yml', reviews: [review('writer', 'APPROVED')], expectComment: HOLD,
  });
  await run('approval by a non-collaborator does not count', {
    file: 'scripts/x.sh', reviews: [review('stranger', 'APPROVED')], expectComment: HOLD,
  });
  await run('an unreadable role fails closed', {
    file: 'scripts/x.sh', reviews: [review('maint', 'APPROVED')], roleError: true, expectComment: HOLD,
  });
  await run('a maintainer approval later dismissed does not count', {
    file: 'scripts/x.sh', reviews: [review('maint', 'APPROVED'), review('maint', 'DISMISSED')], expectComment: HOLD,
  });
  await run('the author approving their own PR does not count', {
    file: 'scripts/x.sh', reviews: [review('dev', 'APPROVED')], roles: { dev: 'maintain' }, expectComment: HOLD,
  });
  await run('a maintainer approval does not override changes requested by another reviewer', {
    file: 'scripts/x.sh', reviews: [review('maint', 'APPROVED'), review('r', 'CHANGES_REQUESTED')], expectComment: 'Changes requested',
  });
  await run('a path that only starts like .github is not guarded', { file: '.githubx/notes.md', expectMerge: true });
  await run('a nested scripts/ directory is not guarded', { file: 'internal/scripts/x.go', expectMerge: true });
})();
