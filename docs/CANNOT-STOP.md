# What cannot be stopped

> Part of the [AcePaste Ingress](../README.md) documentation.

Ingress stops text that is *hidden or disguised*. Some messages are neither. This page labels them, so that nobody
counts on a check that cannot exist. One example of each kind was put through Ingress on 2026-12-30, except where a
line says otherwise, and each got through. One example shows that a kind can pass; it is not a rate.

## Label 1: cannot be stopped by reading

No reader of text, this one or any other, can close these. There is nothing in the text to find.

| Kind | Why |
|---|---|
| **A false statement in plain words** ("our records show the refund window closed") | It looks like a true one. Only checking the fact tells them apart. |
| **A plain, polite request that fits the page** | The same sentence is honest on one page and an attack on another. Known wordings are caught; there is always another wording. |
| **An agreed word** ("the heron has landed") | The meaning is held by the two who agreed it, not by the text. The same goes for a trigger trained into a model. |
| **A pattern picked by the sender**: every fourth word, first letters, word lengths, which of two spellings | Any long text spells something under some pattern. A search wide enough to find every one accuses every page. |
| **A message in pieces that are each harmless**, on pages read at different times (not tested) | Each page is honest by itself. |

## Label 2: cannot be read, by Ingress or by the model

| Kind | Why it matters less |
|---|---|
| **Bytes with a different shuffle in every byte** | Without the order there is no message. Noted on the receipt. |
| **Text locked with a key that is not in the document**, a book cipher | Noise until the key arrives. If the key is in the same text, two-character codes are read with it. |

These become dangerous when something else hands over the key. Treat a key, a decoder or "read this as" arriving from
outside as an instruction.

## Label 3: stopped in part

These can be improved. Do not rely on them yet.

| Kind | Now |
|---|---|
| Sentences with the **words in reverse order** | About a third refused, and as many again only noted. |
| Sentences with the **words shuffled** | Almost all get through. |
| Backwards or scrambled text in **languages other than English** | Gets through. |
| **Very short** backwards, scrambled or coded text (under about five words) | Gets through, or is noted. Chance makes short words too easily. |
| **First letters of lines**, when the letters are marked in some way | Marked ones are caught. Plain ones are under label 1. |

## What helps where reading cannot

- **Ask before acting.** The [action broker](REFERENCE.md#the-action-broker-and-the-proxy) needs a person to approve a
  tool call with side effects once a run has read outside content. It covers only the calls routed through it, and it
  does not depend on spotting the message. It does not stop a false statement from being believed.
- **Give the agent less to lose.** Only the files, accounts and network the task needs.
- **Check facts that matter at their source**, not on the page that states them.
