// n8n Code node "Deduplication" in workflow "SOC - Wazuh alert triage". History: git log.
const WINDOW_MS = 7 * 60 * 1000; // dedup window, 7 minutes

const now = Date.now();

const store = $getWorkflowStaticData('global');

store.dedup = store.dedup ?? {};

// Remove entries more than seven minutes after they were first seen.
for (const [k, v] of Object.entries(store.dedup)) {
  if (now - v.first_seen > WINDOW_MS) delete store.dedup[k];
}


return $input.all().map(item => {
  const key = item.json.dedup_key;
  const hit = store.dedup[key];

  if (hit) {
    hit.count++;
    return { json: { ...item.json, is_duplicate: true,
      duplicate_count: hit.count, first_seen: hit.first_seen } };
  }

  store.dedup[key] = { first_seen: now, count: 1 };
  return { json: { ...item.json, is_duplicate: false, duplicate_count: 1 } };
});
