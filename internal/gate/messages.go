package gate

// A refusal withholds the tool result and tells the caller what to do next.
type refusal struct {
	code    string
	message string
	// fields are the code's details, as the agent's harness can read them.
	fields map[string]any
}

func approvalPending(url, expiresAt string) refusal {
	where, until := "", ""
	if url != "" {
		where = " at " + url
	}
	if expiresAt != "" {
		until = "; the request expires at " + expiresAt
	}
	return refusal{
		code: "approval_pending",
		message: "Approval for this call was requested" + where + until + ". Tell your user. " +
			"Once it is approved, retry the identical call; a call with changed arguments needs a new approval. " +
			"Don't retry before then, and don't loop.",
		fields: present(map[string]any{"url": url, "expires_at": expiresAt}),
	}
}

func approvalDenied(deniedUntil string) refusal {
	when := ""
	if deniedUntil != "" {
		when = " before " + deniedUntil
	}
	return refusal{
		code:    "approval_denied",
		message: "A reviewer denied this call. Don't retry it" + when + "; ask your user what to do.",
		fields:  present(map[string]any{"denied_until": deniedUntil}),
	}
}

func outcomeUnsettled(settleURL string) refusal {
	where := " in open-approval"
	if settleURL != "" {
		where = " at " + settleURL
	}
	return refusal{
		code: "outcome_unsettled",
		message: "An earlier identical call may already have run. " +
			"Ask your user to check whether it did and to settle it" + where + ". Don't retry this call.",
		fields: present(map[string]any{"settle_url": settleURL}),
	}
}

var notPermitted = refusal{
	code:    "not_permitted",
	message: "This call is not allowed. Don't retry it.",
}

var resultUnavailable = refusal{
	code:    "result_unavailable",
	message: "This call may have run, but its result is unavailable. Don't retry it. Ask your user to check the provider.",
}

var approvalUnavailable = refusal{
	code:    "approval_unavailable",
	message: "The approval service is unavailable, so nothing was done. Try again later.",
}

// present drops the empty fields.
func present(fields map[string]any) map[string]any {
	for k, v := range fields {
		if v == "" {
			delete(fields, k)
		}
	}
	return fields
}
