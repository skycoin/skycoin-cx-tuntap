#!/usr/bin/env python3
"""A balance check for a PowerShell file, for want of PowerShell itself.

It reads the file the way PowerShell does, far enough to know strings,
comments and $( ) inside strings, and says whether every brace, bracket
and parenthesis closes, and whether every string ends. It is not the
parser of PowerShell: it cannot see every mistake. It sees the ones a
paste can make.

Usage: psbalance.py <file>
"""
import sys

OPEN = {'{': '}', '(': ')', '[': ']'}
PAIRS = {')': '(', '}': '{', ']': '['}


def fail(line, col, what):
    sys.exit(f'{line}:{col}: {what}')


def check(text):
    """One pass over text. i is the place, stack the open pairs."""
    stack = []
    i, line = 0, 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == '\n':
            line += 1
            i += 1
        elif c == '#':
            # A comment to the end of the line. "#" is a comment only
            # at the start of a token; here it is always after white
            # space, a brace or the start of a line.
            j = text.find('\n', i)
            i = n if j < 0 else j
        elif c == "'":
            # A string in single quotes: nothing escapes in it but a
            # second single quote.
            j = i + 1
            while True:
                if j >= n or text[j] == '\n':
                    fail(line, i + 1, 'a string in single quotes does not end')
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            i = j + 1
        elif c == '"':
            # A string in double quotes: a backtick escapes, "" is a
            # quote, and $( ) holds code that is read like code.
            j = i + 1
            while True:
                if j >= n or text[j] == '\n':
                    fail(line, i + 1, 'a string in double quotes does not end')
                d = text[j]
                if d == '`':
                    j += 2
                elif d == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                    else:
                        break
                elif d == '$' and j + 1 < n and text[j + 1] == '(':
                    j = check_code(text, j + 2, line, stack)
                else:
                    j += 1
            i = j + 1
        elif c in OPEN:
            stack.append((c, line))
            i += 1
        elif c in PAIRS:
            if not stack or stack[-1][0] != PAIRS[c]:
                fail(line, i + 1, f'"{c}" closes nothing that is open')
            stack.pop()
            i += 1
        else:
            i += 1
    if stack:
        c, where = stack[-1]
        fail(where, 1, f'"{c}" is not closed by the end of the file')
    return i


def check_code(text, i, line, stack):
    """Code inside $( ) of a string. It ends at the ) that closes it."""
    depth = len(stack)
    stack.append(('(', line))
    i = check_until_close(text, i, line, stack, depth)
    return i


def check_until_close(text, i, line, stack, depth):
    """check(), but it returns where the pair of the stack's depth
    closes."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == '\n':
            line += 1
            i += 1
        elif c == '#':
            j = text.find('\n', i)
            i = n if j < 0 else j
        elif c == "'":
            j = i + 1
            while True:
                if j >= n or text[j] == '\n':
                    fail(line, i + 1, 'a string in single quotes does not end')
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            i = j + 1
        elif c == '"':
            j = i + 1
            while True:
                if j >= n or text[j] == '\n':
                    fail(line, i + 1, 'a string in double quotes does not end')
                d = text[j]
                if d == '`':
                    j += 2
                elif d == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                    else:
                        break
                elif d == '$' and j + 1 < n and text[j + 1] == '(':
                    j = check_code(text, j + 2, line, stack)
                else:
                    j += 1
            i = j + 1
        elif c in OPEN:
            stack.append((c, line))
            i += 1
        elif c in PAIRS:
            if not stack or stack[-1][0] != PAIRS[c]:
                fail(line, i + 1, f'"{c}" closes nothing that is open')
            stack.pop()
            i += 1
            if len(stack) == depth:
                return i
        else:
            i += 1
    fail(line, 1, '"(" is not closed by the end of the file')


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding='utf-8', newline='') as fh:
        text = fh.read()
    bad = [k for k, ch in enumerate(text) if ord(ch) > 126 or
           (ord(ch) < 32 and ch not in '\r\n')]
    if bad:
        k = bad[0]
        print(f'the file has a character that is not plain ASCII at line '
              f'{text.count(chr(10), 0, k) + 1}: {text[k]!r}')
    check(text.replace('\r', ''))
    print('every brace, bracket, parenthesis and string closes' if not bad
          else 'balanced, but not plain ASCII')


if __name__ == '__main__':
    main()
