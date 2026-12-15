package perms

import (
	"reflect"
	"testing"
)

func TestResolveAddsRolesAllowsAndDeniesWithDenyPrecedence(t *testing.T) {
	roles := []Role{
		{Name: "member", Permissions: []string{TransferList, ShellExec}},
		{Name: "ops", Permissions: []string{ShellExec, InstanceStart}},
	}
	set := Resolve(roles, []string{InstanceStop, ShellExec}, []string{ShellExec, InstanceStop})
	if set.Has(ShellExec) {
		t.Fatal("deny did not win over role and allow")
	}
	if set.Has(InstanceStop) {
		t.Fatal("deny did not win over allow")
	}
	if !set.Has(TransferList) || !set.Has(InstanceStart) {
		t.Fatalf("role permissions missing: %+v", set)
	}
}

func TestResolveWildcardAndDefaultDeny(t *testing.T) {
	set := Resolve([]Role{{Name: "admin", Permissions: []string{All}}}, nil, nil)
	for _, id := range AllIDs() {
		if !set.Has(id) {
			t.Fatalf("wildcard role misses %q", id)
		}
	}
	if set.Has("not.a.permission") {
		t.Fatal("unknown permission appeared in the set")
	}
	empty := Resolve(nil, nil, nil)
	if len(empty) != 0 {
		t.Fatalf("empty grants resolved to %+v", empty)
	}
	denied := Resolve([]Role{{Name: "admin", Permissions: []string{All}}}, nil, []string{All})
	if len(denied) != 0 {
		t.Fatalf("wildcard deny resolved to %+v", denied)
	}
}

func TestResolveIgnoresUnknownIDs(t *testing.T) {
	set := Resolve([]Role{{Name: "x", Permissions: []string{"made.up", ShellExec}}}, []string{"also.made.up"}, nil)
	if !set.Has(ShellExec) || set.Has("made.up") || set.Has("also.made.up") {
		t.Fatalf("resolve = %+v", set)
	}
}

func TestSortNormalizesCatalogOrder(t *testing.T) {
	got := Sort([]string{ShellExec, "bogus", UserRead, ShellExec, DeployRequest})
	want := []string{DeployRequest, ShellExec, UserRead}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Sort = %v, want %v", got, want)
	}
}

func TestDiffReportsAddedAndRemoved(t *testing.T) {
	before := Resolve([]Role{{Name: "r", Permissions: []string{ShellExec, TransferList}}}, nil, nil)
	after := Resolve([]Role{{Name: "r", Permissions: []string{ShellExec, LogsView}}}, nil, nil)
	added, removed := Diff(before, after)
	if !reflect.DeepEqual(added, []string{LogsView}) {
		t.Fatalf("added = %v", added)
	}
	if !reflect.DeepEqual(removed, []string{TransferList}) {
		t.Fatalf("removed = %v", removed)
	}
}

func TestDefaultMemberMatchesPreRoleAbilities(t *testing.T) {
	want := []string{DeployRequest, TransferList, TransferUpload, TransferDownload, TransferDelete, ShellExec, ServiceOpen}
	got := Sort(DefaultMember())
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DefaultMember = %v, want %v", got, want)
	}
	// A member must not hold any administrative operation by default.
	for _, forbidden := range []string{UserRead, UserManage, RoleManage, LogsView, InstanceStart, InstanceDelete, DeployExecute, DeployApprove, SecretRead} {
		for _, id := range got {
			if id == forbidden {
				t.Fatalf("member default grants %q", forbidden)
			}
		}
	}
}

func TestCatalogIDsAreUnique(t *testing.T) {
	seen := make(map[string]bool)
	for _, def := range Catalog() {
		if seen[def.ID] {
			t.Fatalf("duplicate permission %q", def.ID)
		}
		seen[def.ID] = true
		if !Valid(def.ID) {
			t.Fatalf("catalog permission %q is not valid", def.ID)
		}
		if len(IDsByGroup(def.Group)) == 0 {
			t.Fatalf("group %q is empty", def.Group)
		}
	}
}
