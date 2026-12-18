Extended attacks (report Section 4.2.9)

abuse-cases.mjs starts its own copy of the server for each case and runs 12
harder attacks: many sources at once, and an insider who can edit the database.

Run from the project folder in PowerShell:
  git switch main
  $env:SECUREFIN_APP = "$PWD"
  node evidence/extended/abuse-cases.mjs

Output:
  07-extended-before.txt   original code, 5 of 12 cases pass
  08-extended-after.txt    after fix F7, 6 of 12 cases pass
