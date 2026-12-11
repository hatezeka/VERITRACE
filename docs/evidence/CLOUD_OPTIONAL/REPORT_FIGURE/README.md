# CLOUD_OPTIONAL / REPORT_FIGURE: workflow figure in the PoC report

`docs/competition/report/figure.py` draws `veritrace_workflow.png` with matplotlib. `build.py` inserts it after
the paragraph that starts "What VERITRACE does.", at 16 cm wide, as an inline picture with alt text. The insert
refuses a document that already holds the figure. The figure shows:

- the producer;
- the seal and signature;
- the Compellio Registry commitment;
- the approved package;
- the recipient's standalone verifier re-reading the Registry and the chain;
- the three outcomes.

## Page count (LibreOffice render, Cloud workspace)

| Report | Pages |
|---|---|
| The docx at `8aa70ab`, as built by VS Code with run A's evidence line | 3 |
| The same docx with the figure inserted | 3 |

The rendered PDF is kept as `report-8aa70ab-with-figure-libreoffice.pdf`. It still shows the five `[OWNER: …]`
placeholders.

Word may paginate slightly differently from LibreOffice. The limit is 4 pages, and page 3 still has free space.
The owner's final export settles it.
