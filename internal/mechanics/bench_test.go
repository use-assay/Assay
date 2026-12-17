package mechanics_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/use-assay/assay/internal/eval"
	"github.com/use-assay/assay/internal/mechanics"
)

// corpusSubjects loads every committed corpus subject once so the benchmark
// measures the engine, not fixture parsing.
func corpusSubjects(b *testing.B) map[string]*mechanics.Subject {
	b.Helper()
	labels, err := eval.Corpus("testdata")
	if err != nil {
		b.Fatalf("corpus: %v", err)
	}
	out := make(map[string]*mechanics.Subject, len(labels))
	for _, l := range labels {
		if l.Unknown {
			continue
		}
		s, err := eval.LoadSubject("testdata", l.Dir)
		if err != nil {
			b.Fatalf("load %s: %v", l.Dir, err)
		}
		out[l.Dir] = s
	}
	return out
}

func BenchmarkEngineCorpus(b *testing.B) {
	eng := mechanics.NewEngine()
	subjects := corpusSubjects(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, s := range subjects {
			if _, err := eng.Run(ctx, s); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkReportJSONEncode(b *testing.B) {
	eng := mechanics.NewEngine()
	subjects := corpusSubjects(b)
	reports := make([]*mechanics.Report, 0, len(subjects))
	for _, s := range subjects {
		rep, err := eng.Run(context.Background(), s)
		if err != nil {
			b.Fatal(err)
		}
		reports = append(reports, rep)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, rep := range reports {
			if _, err := json.Marshal(rep); err != nil {
				b.Fatal(err)
			}
		}
	}
}
