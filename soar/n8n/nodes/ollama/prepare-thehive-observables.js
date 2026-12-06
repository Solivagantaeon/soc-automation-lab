// n8n Code node: Prepare TheHive Observables. Mode: Run Once for All Items.
return $input.all().flatMap((created, index) => {
  const candidate = $('Prepare TheHive Handoff').itemMatching(index).json;
  const receipt = created.json;
  const alertId = receipt._id ?? receipt.id;

  if (!alertId) throw new Error('Create an alert returned no alert ID.');
  if (candidate.llm_review?.source_ref !== candidate.sourceRef ||
      (receipt.sourceRef !== undefined && receipt.sourceRef !== candidate.sourceRef)) {
    throw new Error('The created alert does not match the reviewed candidate.');
  }
  if (!Array.isArray(candidate.thehive_observables)) {
    throw new Error('The reviewed candidate is missing its observable list.');
  }

  return candidate.thehive_observables.map(observable => ({
    json: { ...observable, alertId },
    pairedItem: { item: index },
  }));
});
