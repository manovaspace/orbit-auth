package authorization

import (
	"fmt"
	"sort"
)

// PermissionSpec declares one permission a module knows about. Keys use the
// product's `<module>.<resource>.<action>` convention and the same identifier
// rules as roles. Implies lists permissions granted at check time (one level,
// no cycles) whenever this permission is held.
type PermissionSpec struct {
	Key         Permission
	Description string
	Implies     []Permission
}

// Catalog is an immutable set of permissions. A permission that is not in the
// catalog is never granted, even if a role references it.
type Catalog struct {
	specs     map[Permission]PermissionSpec
	impliedBy map[Permission][]Permission
}

// NewCatalog validates and copies the declared permissions. It rejects an
// invalid identifier, a duplicate key, an unknown implied key, and any
// implication cycle.
func NewCatalog(perms ...PermissionSpec) (*Catalog, error) {
	catalog := &Catalog{
		specs:     make(map[Permission]PermissionSpec, len(perms)),
		impliedBy: make(map[Permission][]Permission, len(perms)),
	}
	for _, spec := range perms {
		if err := validateIdentifier("permission", string(spec.Key)); err != nil {
			return nil, err
		}
		if _, exists := catalog.specs[spec.Key]; exists {
			return nil, fmt.Errorf("duplicate permission %q", spec.Key)
		}
		var implies []Permission
		if len(spec.Implies) > 0 {
			implies = make([]Permission, 0, len(spec.Implies))
			seenImplies := make(map[Permission]struct{}, len(spec.Implies))
			for _, implied := range spec.Implies {
				if err := validateIdentifier("permission", string(implied)); err != nil {
					return nil, err
				}
				if _, dup := seenImplies[implied]; dup {
					continue
				}
				seenImplies[implied] = struct{}{}
				implies = append(implies, implied)
				catalog.impliedBy[implied] = append(catalog.impliedBy[implied], spec.Key)
			}
		}
		spec.Implies = implies
		catalog.specs[spec.Key] = spec
	}

	if err := validateImpliesGraph(catalog.specs); err != nil {
		return nil, err
	}
	return catalog, nil
}

func validateImpliesGraph(specs map[Permission]PermissionSpec) error {
	keys := make([]Permission, 0, len(specs))
	for key, spec := range specs {
		for _, implied := range spec.Implies {
			if _, ok := specs[implied]; !ok {
				return fmt.Errorf("permission %q implies unknown permission %q", key, implied)
			}
		}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[Permission]int, len(specs))
	var visit func(Permission) error
	visit = func(key Permission) error {
		state[key] = visiting
		for _, implied := range specs[key].Implies {
			switch state[implied] {
			case visiting:
				return fmt.Errorf("permission implication cycle: %q implies %q", key, implied)
			case unvisited:
				if err := visit(implied); err != nil {
					return err
				}
			}
		}
		state[key] = visited
		return nil
	}

	for _, key := range keys {
		if state[key] == unvisited {
			if err := visit(key); err != nil {
				return err
			}
		}
	}
	return nil
}

// Has reports whether the permission is in the catalog. A nil catalog has no
// permissions.
func (c *Catalog) Has(permission Permission) bool {
	if c == nil {
		return false
	}
	_, ok := c.specs[permission]
	return ok
}

// grantsPermission reports whether granted holds target directly or via one
// level of declared permission implication.
func (c *Catalog) grantsPermission(granted map[Permission]struct{}, target Permission) bool {
	if _, ok := granted[target]; ok {
		return true
	}
	if c == nil {
		return false
	}
	for _, parent := range c.impliedBy[target] {
		if _, ok := granted[parent]; ok {
			return true
		}
	}
	return false
}

// All returns every permission spec sorted by key. Callers may mutate the
// returned slice; the catalog keeps its own copy.
func (c *Catalog) All() []PermissionSpec {
	if c == nil {
		return []PermissionSpec{}
	}
	specs := make([]PermissionSpec, 0, len(c.specs))
	for _, spec := range c.specs {
		if len(spec.Implies) > 0 {
			spec.Implies = append([]Permission(nil), spec.Implies...)
		}
		specs = append(specs, spec)
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Key < specs[j].Key })
	return specs
}

// ValidateRoles checks that roles use valid identifiers and that every
// permission they grant is declared in the catalog. It is meant to run when a
// module seeds system roles or validates a role from an API request.
func ValidateRoles(catalog *Catalog, roles []RoleDef) error {
	if catalog == nil {
		return fmt.Errorf("authorization catalog is required")
	}

	seen := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if err := validateIdentifier("role", role.Key); err != nil {
			return err
		}
		if _, exists := seen[role.Key]; exists {
			return fmt.Errorf("duplicate role %q", role.Key)
		}
		seen[role.Key] = struct{}{}

		for _, permission := range role.Permissions {
			if err := validateIdentifier("permission", string(permission)); err != nil {
				return err
			}
			if !catalog.Has(permission) {
				return fmt.Errorf("role %q references unknown permission %q", role.Key, permission)
			}
		}
	}
	return nil
}
