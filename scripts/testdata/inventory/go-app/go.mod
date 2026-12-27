module github.com/lab-owner/go-app

go 1.26.0

require (
	example.internal/lab/util v0.0.0
	github.com/lab-example/widget v1.2.3
)

replace example.internal/lab/util => ./util
