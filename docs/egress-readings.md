# What the egress check reads

The `egress` gate looks for personal identifiers in the text that is about to
leave for the model. This page lists the forms in which it reads that text, the
harmless text it can refuse, and what it does not catch. `README.md` has the
short version.

## What it refuses

The gate refuses what the pinned detectors of ai-data-boundary-proxy read as:

- a social security, card, phone, account or medical record number
- an email or IPv4 address
- a postal code
- a sex, job title or employer written after its usual word
- a date of birth: a date after its usual word, or any date from 1900 to 2099
  written month/day/year

It has no roster of names and reads none.

Examples it refuses: "My role: Senior Engineer", "She works at Acme Corp",
"Invoice date: 01/15/2024" and a dotted version number such as 10.0.0.1.

## The forms it reads

The gate errs toward refusing. It takes out the tags and fence lines `layers`
writes around the text, and then reads the text as written and in each form
below.

### Marks and spaces between digits

- any one mark or dash between two digits read as a space, a decimal point
  excepted
- a run of two or more marks or dashes read the same way, with or without
  spaces, line breaks or invisible characters beside or between them
- a tab or a run of spaces between digit groups read as one space
- a run of two or more spaces read as a group mark, and every other space
  removed
- the groups of a run of lines that each hold one digit group read joined,
  together with the last group of the line before and the first of the line
  after, when their lengths are a social security, phone or card number's
  layout

### Characters written apart or run together

- every `_` read as a space; each `_` at the edge of a word is read as one
  before any other reading on this page
- characters written one by one, a space between each, closed up, with the
  wider space between their words read as one space
- every space removed, and each tab or line break read as a break
- the whitespace that holds a tab between single characters removed, and each
  line break read as a break

The last two are also built a line at a time, with a space where a letter meets
a digit, and with marks between digits read as above.

### Longer runs of digits

- each card-shaped stretch of a longer run of digit groups on its own,
  including one that starts or ends inside a longer group, or both, as when
  cards are written in groups with nothing between one card and the next
- each stretch in a social security or phone number's layout whose last group
  is the start of a longer one

### Other characters for the same thing

- a combining mark taken off the letter it is written on
- a dash near a digit, or before a word that holds one, read as a hyphen
- a fraction or division slash read as `/`
- every script's digits read as 0 to 9
- a spelled-out "[at]" read as the sign

### Encodings

- HTML references, URL escapes and `\u`, `\U`, `\u{}`, `%u` and `\x` escapes
  read up to eight levels deep, a run of `\u` as UTF-16 and a run of `\x` as
  UTF-8
- each base64 run of eight or more characters decoded, by itself or as a part
  of it beside a `/`, when the result is text

The eight levels are for one escape inside another; text nested deeper is
refused unread. Every reading on this page is applied again to what an escape
or a base64 run decodes to. Where one kind of encoding holds another, or base64
holds base64, that is at least two deep and often three.

### Labels

- a label's line joined to the next
- "account number", "MRN no.", "patient id" or "record", and their plurals and
  possessives ("accounts", "MRN's"), read as the short label
- the digits after a record or account label read joined however they are
  spaced or marked, also after the label and "is", "was" or "=", or up to four
  marks, quotes or brackets
- those labels read in a field's name as code writes it too:
  "record_1234567", `"account_number": "12345678"`, "accountNumber"
- a birth date's or a sex's label read when quotes, stars, a table's edge, "="
  or "is" stand between it and its value (`"dob": "1990-04-12"`)
- a job title's or an employer's label read when quotes or stars stand beside
  its colon

## Harmless text it can refuse

A message whose words or numbers only look like an identifier, as written or in
one of those forms, can be refused.

### As a postal code

- a lone five-digit number: "page 34567", "user_id_12345"
- two numbers that make five digits read together: "Q3 2024", "May 5 2024",
  "20 000 people"
- six digits written one at a time after a dash, a slash or a point and
  another character: "x - 1 2 3 4 5 6"
- a five-digit dollar amount after a label: "account: $12500"

A five-digit number is not counted where it falls by chance in a hash. That is
a run of 24 or more letters, digits or base64 marks with a letter or digit of
the run on each side of the number, or with the number at an end when the run
holds letters and digits alone. A UUID counts as such a run, even inside a
longer one.

Any postal code hidden that way leaves. One beside a `+`, `/`, `_`, `-` or `=`,
as a record number in a link or a file name is, still counts, and so does one
right after a record or account label (`mrn`, `acct`, `account`, `record`,
`patient`, or `id` where it starts a word).

### As a social security, phone or card number

- a hash whose digits run to nine or more, as a social security or phone
  number: about one random SHA-256 digest in six is refused
- a git hash, the same way
- a list of small numbers, as a phone or card number
- a column of three or four numbers written one per line beside a line holding
  another number ("Bins: 6", then "688", "790", "0661"), with or without a
  blank line between them, as a phone number
- three numbers whose lengths are a social security or phone number's, split by
  `/`, `:` or `|`, or joined by an arrow or a doubled mark ("120/80/4000",
  "100->200->3000"), as a social security or phone number
- a line of nine or ten single digits a space or a tab apart, as a social
  security or phone number
- a latitude and longitude on one line, as a social security or phone number
- a parcel tracking number, or a table of numbers padded with spaces, as a
  phone number
- figures with thousands separators split by `/`, as a card number:
  "4,111 / 1,111 / 1,111 / 1,111"
- a range of two year-month-day dates joined by a dash, as a card number
- a list of clock times or of four-digit numbers ("20:55, 19:43, 17:06, 19:51",
  "5478, 9748, 6053, 1050"), as a card number

The digits of an escape written between two numbers ("page 1999%E2%80%9320045")
can read as part of them.

### As an account or record number

- an amount, date or time range after an account or record label:
  "account 1250.75 is overdue", "account 1234 . 56", "acct 2023-2024 summary",
  "Accounts: 1815091 legacy rows removed"
- a number in the next clause after a label and a mark: "Re: account; 3570386
  emails bounced"
- a name ending in account, acct or mrn, glued or not, and followed by six to
  twelve digits after an account label or six to ten after a record label:
  "serviceAccount20241108", "record_20241108.log"

### As a sex, job title or employer

- a word after "s e x :" that starts with "m" or "f", when a wider space or a
  line break sets that letter apart from the rest: "s e x :  m a t h", "s e x :
  m aths"
- "male", "female", "m" or "f" after "sex" or "gender" and "is", "was", "=", a
  mark or a line break: "the gender is female-dominated"; "Gender", then "Male
  students scored"; "what is sex | f(x)"
- capitalized words after "title", "role", "position" or "employer" and a colon
  with quotes or stars beside it: `"title": "Home Page"`

## What it does not catch

Text in these forms can leave for the model, unless something else in it is
refused.

### Shapes the detectors do not know

- a birth date with its month as a word
- a birth date written year-month-day after "born" or "birthday", or with a
  bracket or a comma after its label
- a month/day/year date with a two-digit year, or a date with the day first and
  past the twelfth, when no "DOB" or "date of birth" is right before it
- a phone number without its area code or outside the North American layout
- a postal code with a letter or fewer than five digits, or with more and no
  "zip" or "postal code" right before it
- a social security number in a range never issued
- a number after "MRN" or an account label that has a letter in it or fewer
  than five digits
- an account number of more than twelve digits, or a number of more than ten
  after "MRN" or "record" that is not also in a phone number's layout
- an email address whose name is in another alphabet
- an address whose dots are ideographic full stops
- a job title or an employer without a capital, or after "is" or "="
- a job title given as the value of an argument named for it
- a sex with only a space, a comma or a bracket after its label
- a birth date with `_` between its parts

### Labels it does not connect to the number

- a record or account number set apart from its label by other words, or with a
  word such as "id" or "numbers" between them ("account_id=99887766")
- a label spelled another way: "M.R.N.", "A/C No.", letters from another
  alphabet, or an accent on one with the number in groups
- a label written after its number: "1234567 is the MRN"

### Other spellings and encodings

- an identifier spelled out in words, reversed, or written in hex, base32 or
  quoted-printable, though its digits can still read as some other number
- an identifier or its label right after a `%` that is itself escaped twice or
  more ("%252510.0.0.1"), or written as another kind of escape
  ("&#37;2510.0.0.1")
- a label right after a `%` escaped once
  ("%25account%20number%3A%201234%205678")
- an identifier in an escape a part of which is escaped ("2&#4%39;9-46-7884")
- some labeled identifiers in base64 with other words or numbers glued to it
  (`refTVJOOiAxMjM0NTY3ref`); most identifiers glued that way are still read
- an identifier in base64 that is cut into parts, with blank glyphs, or another
  space outside ASCII, between its words

### Numbers beside other numbers

- a card inside a longer run of digits written with no group marks
- a social security or phone number whose first group is the end of a longer
  one
- a social security, phone or card number written a digit at a time with no
  group marks, right beside another number on the same line
- a number written a group per line inside a longer column of numbers
- two numbers each written a digit at a time, with no group marks and only a
  space between them, which it reads as one number; a tab between them is read
  as a space once spotlighting has marked it
- a postal code written a digit at a time with a mark between the digits or
  another number right after it, or one written in two parts with another
  number beside it ("606 01 123")

### Characters set apart

- an identifier with its characters set apart that has two or more other lone
  characters on one side of it ("s e x : m a l e B 3 x")
- one with a word beside it when more than one space stands between those
  characters
- one with some other mix of lone characters, marks and wider spaces around it
