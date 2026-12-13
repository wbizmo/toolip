// Only recover drafts created during this invocation. Never adopt a prior draft.
export async function createVerifiedDraft({ expected, find, create, pause }) {
  if ((await find()).length !== 0) throw new Error('Release already exists');
  let acknowledged = false;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (!acknowledged) {
      try {
        await create();
        acknowledged = true;
      } catch {
        // A transport failure does not establish whether creation committed.
      }
    }
    await pause(attempt);
    const matches = await find();
    if (matches.length === 0) continue;
    const [draft] = matches;
    if (
      matches.length !== 1 ||
      draft.draft !== true ||
      draft.prerelease !== false ||
      !Number.isSafeInteger(draft.id) ||
      draft.id <= 0 ||
      draft.tag_name !== expected.tag_name ||
      draft.target_commitish !== expected.target_commitish ||
      draft.name !== expected.name ||
      typeof draft.body !== 'string' ||
      draft.body.trimEnd() !== expected.body.trimEnd() ||
      !Array.isArray(draft.assets) ||
      draft.assets.length !== 0
    ) {
      throw new Error('Conflicting release draft; refusing recovery');
    }
    return draft;
  }
  throw new Error('Draft creation could not be verified after three attempts');
}
