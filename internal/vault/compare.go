package vault

import "database/sql"

// CompareProject is deliberately unavailable over RPC. A caller allowed to
// manage metadata must not gain an oracle for guessing existing secrets.
func CompareProject(values [][]byte) ([][]string, map[string]bool, error) {
	v, err := openProjectVault()
	if err != nil {
		return nil, nil, err
	}
	defer v.db.Close()
	indices := map[string][]int{}
	for i, value := range values {
		if len(value) > 0 {
			indices[string(value)] = append(indices[string(value)], i)
		}
	}
	matches := make([][]string, len(values))
	active := map[string]bool{}
	err = v.write(func(tx *sql.Tx) error {
		var ready int
		if err := tx.QueryRow(`SELECT 1 FROM vault WHERE needs_review=0`).Scan(&ready); err != nil {
			return err
		}
		refs, err := collect(tx, `SELECT s.id,s.path,s.version FROM secrets s JOIN versions v ON v.secret=s.id AND v.version=s.version WHERE s.deleted=0 AND EXISTS(SELECT 1 FROM json_each(v.fields) WHERE value='value') ORDER BY s.path`, func(rows *sql.Rows, r *projectRef) error { return rows.Scan(&r.ID, &r.Path, &r.Version) })
		if err != nil {
			return err
		}
		for _, ref := range refs {
			if len(indices) == 0 {
				active[ref.Path] = true
				continue
			}
			fields, err := v.readVersion(tx, ref.ID, ref.Version)
			if err != nil {
				return err
			}
			value := fields["value"]
			active[ref.Path] = len(value) > 0
			for _, i := range indices[string(value)] {
				matches[i] = append(matches[i], ref.Path)
			}
			for _, data := range fields {
				clear(data)
			}
		}
		return nil
	})
	return matches, active, err
}
