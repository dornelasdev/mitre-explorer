package cli

import (
	"errors"
	"io"
	"strings"
	"testing"

	"mitre-explorer/internal/attack"
)

func hierarchyFixture(cache attack.CacheData) (attack.CacheData, attack.Technique) {
	parent := cache.Techniques[0]
	child := attack.Technique{ID: parent.ID + ".001", Name: "Example sub-technique"}
	cache.Techniques = append(cache.Techniques, child)
	cache.Relationships = append(cache.Relationships, attack.Relationship{
		Type: "subtechnique-of", SourceType: "technique", SourceID: child.ID,
		TargetType: "technique", TargetID: parent.ID,
	})
	return cache, child
}

func TestShowTechniqueHierarchyAcrossMatrices(t *testing.T) {
	for _, matrix := range []MatrixConfig{enterpriseMatrix, mobileMatrix, icsMatrix} {
		t.Run(matrix.Name, func(t *testing.T) {
			app, output, diagnostics, cache := newMatrixFixtureApp(t, matrix, "")
			cache, child := hierarchyFixture(cache)
			if err := attack.SaveCacheData(app.matrix.CachePath, cache); err != nil {
				t.Fatal(err)
			}
			parent := cache.Techniques[0]
			for _, tc := range []struct {
				args []string
				want string
			}{
				{[]string{"show", parent.ID, "--hierarchy"}, "Sub-technique"},
				{[]string{"show", child.ID, "--hierarchy"}, "Parent"},
				{[]string{"show", child.ID, "--all"}, "Parent"},
				{[]string{"show", parent.ID}, ""},
			} {
				output.Reset()
				if code := app.Run(tc.args, "test"); code != 0 || diagnostics.Len() != 0 {
					t.Fatalf("%v exit %d: %s", tc.args, code, diagnostics.String())
				}
				got := output.String()
				if tc.want == "" {
					if strings.Contains(got, "Technique Hierarchy") {
						t.Fatalf("default show unexpectedly expanded hierarchy:\n%s", got)
					}
				} else if !strings.Contains(got, "Technique Hierarchy") || !strings.Contains(got, tc.want) ||
					!strings.Contains(got, parent.Name) || !strings.Contains(got, child.Name) {
					t.Fatalf("%v lacks a direct hierarchy row:\n%s", tc.args, got)
				}
				if strings.Contains(got, cache.Groups[0].ID) {
					t.Fatalf("child inherited the parent's group mapping:\n%s", got)
				}
			}
		})
	}
}

func TestGuidedTechniqueHierarchyNavigation(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		details     int
		menu        bool
		wantErr     error
	}{
		{"child and back", "7\n1\nb\nb\n", 3, false, nil},
		{"child to parent and back", "7\n1\n7\n1\nb\nb\nb\n", 5, false, nil},
		{"invalid then cancel", "7\n99\nb\nb\n", 1, false, nil},
		{"quit from picker", "7\nq\n", 1, true, nil},
		{"end of input in picker", "7\n", 1, false, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, output, _, cache := newMatrixFixtureApp(t, enterpriseMatrix, tc.input)
			cache, child := hierarchyFixture(cache)
			menu, err := app.runGuidedTechnique(cache, cache.Techniques[0])
			if menu != tc.menu || !errors.Is(err, tc.wantErr) {
				t.Fatalf("returned menu=%v err=%v; want %v, %v", menu, err, tc.menu, tc.wantErr)
			}
			got := output.String()
			if strings.Count(got, "Technique Details") != tc.details || !strings.Contains(got, child.Name) || !strings.Contains(got, "[7] View technique hierarchy") {
				t.Fatalf("unexpected guided navigation:\n%s", got)
			}
			if tc.details > 1 && (!strings.Contains(got, "ID: "+child.ID) || !strings.Contains(got, "Back to the previous technique")) {
				t.Fatalf("child did not open a navigable details page:\n%s", got)
			}
		})
	}
}
