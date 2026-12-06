// n8n Code node: Return Reviewed Alert. Mode: Run Once for Each Item.
const original = $('Prepare TheHive Review').item.json.original;
const audit = $json;
if (audit.source_ref !== original.sourceRef ||
    !['approved', 'declined', 'pending_review'].includes(audit.review_status)) {
  throw new Error('The saved review could not be matched to its TheHive candidate.');
}
return { json: {
  ...original,
  llm_review: {
    status: audit.review_status,
    source_ref: audit.source_ref,
    analyst_note: audit.analyst_note,
    model: audit.model,
    prompt_version: audit.prompt_version,
    execution_id: audit.execution_id,
    triage: JSON.parse(audit.triage_json),
  },
} };
