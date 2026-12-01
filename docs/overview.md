# Krino in plain English

**Krino finds the security problems in your software that actually matter,
and checks that the fix works before you use it.**

## The problem

Modern apps are built from hundreds of pieces of other people's software.
Every day, security flaws are discovered in some of those pieces.

Tools that look for these flaws usually report hundreds of them at once. Most
don't matter much. A few matter a great deal. And for each one, the tool says
little more than "upgrade" — without saying whether the upgrade will break
your app.

So teams either ignore the list, or spend weeks working through it in the
wrong order.

Think of a car dashboard with 87 warning lights on. You don't need someone to
tell you all 87 are on. You need someone to tell you which two to deal with
today, then to test-drive the car after the repair.

## What Krino does

1. **It looks.** Krino reads everything inside your app's package — the
   software it is built from — and checks each piece against public lists of
   known security flaws.
2. **It sorts.** It puts the few problems that matter first: the ones
   attackers are actually using right now, and the ones on things reachable
   from the internet. Those get a deadline. Everything else waits its turn.
3. **It tests the fix.** It builds a copy of your app with the fix applied,
   runs it in a sealed box, and tells you whether your app still works.

Then it can hand a developer the change, ready to review, with the test
results attached.

## A real example

We scanned a widely used public image from Microsoft:

- **87** security problems found
- **2** of them can be fixed today
- **51** go away by moving to the newer version of the image
- **0** new problems that move introduces

## Who it's for

- **People who build apps**, who want to know which fixes are safe to take.
- **People who run them**, who need a short list, not a long one.
- **People responsible for risk**, who need to know whether the team is
  keeping up.

## What it will never do

- **Change anything on its own.** A person always reviews and approves.
- **Take access nobody gave it.** Anything sensitive needs an administrator's
  say-so.
- **Pretend.** If it couldn't check something, it says so instead of calling
  it safe.

## Where it is today

**Works today:** checking the software inside an app's package (its
container image), sorting the problems, testing fixes, and preparing the
change for review.

**Coming next:** watching apps while they run, checking virtual machines and
more kinds of software, and a web dashboard.

## Words you might see

- **Container image:** the packaged form of an app, holding the app and
  everything it needs to run.
- **Vulnerability:** a security flaw in a piece of software. Each known one
  has a code like *CVE-2024-28085*.
- **Exploited:** attackers are actually using the flaw, not just able to in
  theory.
- **Pull request:** a proposed change that a developer reviews before it is
  accepted.

---

To start using it, read the [user guide](guide.md).
