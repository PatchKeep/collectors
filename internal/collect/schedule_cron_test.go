package collect

import "testing"

func TestCronSourceMarkerScope(t *testing.T) {
	const replacement = "17 3 * * 1 refresh # patkp:api"
	for _, marker := range []string{"# patkp:api", "# patchkeep:api"} {
		t.Run(marker, func(t *testing.T) {
			const job = "17 3 * * * refresh "
			unrelated := job + marker + "-prod\n" +
				"  # " + job + marker + "  \n" +
				job + marker + " extra\n" +
				"17 3 * * * echo" + marker + "\n"
			if crontabHasSourceMarker(unrelated, "api") {
				t.Error("found a schedule without an active, standalone marker")
			}
			if got, removed := removeCronSourceLines(unrelated, "api"); removed || got != unrelated {
				t.Errorf("removal touched unrelated jobs: %q, removed=%v", got, removed)
			}
			if got, replaced := upsertCronSourceLine(unrelated, "api", replacement); replaced || got != unrelated+replacement+"\n" {
				t.Errorf("addition touched unrelated jobs: %q, replaced=%v", got, replaced)
			}

			const tail = "\r\n0 2 * * * other\r\n"
			active := unrelated + job + marker + "  \t\r\n" + tail
			if !crontabHasSourceMarker(active, "api") {
				t.Error("missed active marker with trailing whitespace")
			}
			if got, removed := removeCronSourceLines(active, "api"); !removed || got != unrelated+tail {
				t.Errorf("wrong removal: %q, removed=%v", got, removed)
			}
			if got, replaced := upsertCronSourceLine(active, "api", replacement); !replaced || got != unrelated+replacement+"\n"+tail {
				t.Errorf("wrong replacement: %q, replaced=%v", got, replaced)
			}
		})
	}
}

func TestCronAppendAfterUnterminatedLine(t *testing.T) {
	const other = "0 1 * * * backup"
	const line = "17 3 * * * refresh # patkp:api"
	if got, replaced := upsertCronSourceLine(other, "api", line); replaced || got != other+"\n"+line+"\n" {
		t.Fatalf("appending to unterminated line: %q, replaced=%v", got, replaced)
	}
}
