package db

// AuditEvent records a security-relevant change made through the admin API.
// Passwords, tokens and upstream secrets are never written here.
type AuditEvent struct {
	ID            int64  `json:"id"`
	ActorUserID   int64  `json:"actor_user_id"`
	SubjectUserID int64  `json:"subject_user_id"`
	Action        string `json:"action"`
	Outcome       string `json:"outcome"`
	Reason        string `json:"reason,omitempty"`
	BeforeJSON    string `json:"before_json,omitempty"`
	AfterJSON     string `json:"after_json,omitempty"`
	ClientIP      string `json:"client_ip,omitempty"`
	CreatedAt     string `json:"created_at"`
}

// RecordAudit appends one audit row. Audit failures must not break the business
// operation that already committed, so callers may ignore the returned error.
func RecordAudit(actorID, subjectID int64, action, outcome, reason, before, after, ip string) error {
	_, err := DB.Exec(
		`INSERT INTO audit_events
			(actor_user_id, subject_user_id, action, outcome, reason, before_json, after_json, client_ip, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		actorID, subjectID, action, outcome, reason, before, after, ip, Now(),
	)
	return err
}

// ListAuditEvents returns the newest audit rows first, optionally filtered by
// subject user id.
func ListAuditEvents(subjectID int64, limit, offset int) ([]AuditEvent, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where := ""
	args := []any{}
	if subjectID > 0 {
		where = ` WHERE subject_user_id = ?`
		args = append(args, subjectID)
	}
	var total int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM audit_events`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := DB.Query(
		`SELECT id, COALESCE(actor_user_id,0), COALESCE(subject_user_id,0), action, outcome,
		        COALESCE(reason,''), COALESCE(before_json,''), COALESCE(after_json,''),
		        COALESCE(client_ip,''), created_at
		 FROM audit_events`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, args...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.ActorUserID, &e.SubjectUserID, &e.Action, &e.Outcome,
			&e.Reason, &e.BeforeJSON, &e.AfterJSON, &e.ClientIP, &e.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}
