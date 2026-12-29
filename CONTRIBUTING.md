# Helping

**The most useful thing you can send is a wrong answer.** If LockCensus missed an algorithm, or named one that is not there,
[open an issue](https://github.com/JampaniKomal/LockCensus/issues/new) with:

- the name, version and download page of the program,
- what LockCensus said,
- what is right, and how you know. A link to a line of source code is best.

Do not attach software that you may not share, and do not post a customer's report.

## Changing the code

You need [Go](https://go.dev/dl/) 1.27 or newer.

```
go test ./...
go vet ./...
```

- [How it works](docs/how-it-works.md) shows which folder does what.
- Every fix needs a test. Use a small file made for the test, never a vendor's program.
- A change that finds more must not raise more false alarms. [bench/README.md](bench/README.md) shows how to measure both.
- The five rules at the end of [the plan](docs/PLAN.md) always hold. The first: never run the software being scanned.
