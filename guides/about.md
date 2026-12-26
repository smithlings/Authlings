# Why I made this

Security responsibilities that are distributed across too many independently configured components are easier to misunderstand, overlook, or incorrectly integrate. Combine this with the fact that faculty and professional environments are always rushing to fight a timeline and cram information, we have built an increasingly unfriendly environment for getting things done right.

"It works" and "it solves the problem it was meant to solve" are two very different claims. An
RFC isn't just an API spec you go and implement. A lot of the rules in there exist to close one
specific hole.

Too often people are taught to follow standards, documentation and security advice without
understanding why those rules exist in the first place. Institutions and common resources talk
about "how secure" and not really "secure how". So each exercise here asks: what attack is this
rule stopping, and which parts of my system have to cooperate to stop it?

Take "SHA-256 is secure". It is true when you need integrity, a signature or an HMAC. It stops
being true on passwords, because SHA-256 was designed to be fast, and whoever steals your
database is guessing as fast as their hardware allows.

A few more:

| The sentence               | True when                                      | Breaks when                                              | Where it is here         |
| -------------------------- | ---------------------------------------------- | -------------------------------------------------------- | ------------------------ |
| Follow the RFC             | you know what each rule is there to stop       | the guarantee spans several modules and nobody checks it | 01_foundations, 08_oauth |
| Never roll your own crypto | it means ciphers, hashes and signature schemes | it is read as "never write the policy around them"       | 07_jose                  |
| If it works, it works      | no other module relies on its edge cases       | other modules rely on properties nobody wrote down       | the `wire` exercises     |

The first exercise is about the OAuth `state` parameter. RFC 6749 marks it RECOMMENDED, and
plenty of login flows read that as optional and leave it out. A flow with neither `state` nor
PKCE lets an attacker sign a victim in to the attacker's own account. The opposite happens too:
you can follow a rule carefully and defend against an attack your design does not even have.

## Not included

- Libraries for production. Use `node:crypto` and WebCrypto, jose, openid-client or
  oauth4webapi, @simplewebauthn/server, and Cedar. Each chapter README says which, and what it
  still leaves to you.
- Checklists. The [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org) covers them.
- Cryptanalysis: padding oracles, invalid curves, hash collisions.
  [cryptopals](https://cryptopals.com) teaches those.
- Attacking live systems. [PortSwigger Web Security Academy](https://portswigger.net/web-security)
  has hosted labs. The attacks here target code in the same file.

## A sidenote on Express

This isn't me being critical of the express framework, but I disagree with using it in production because it is relatively bloated (when you bring in a bunch of express specific middlewares and stuff it gets big really fast), while still being minimal in feature (in that sense lacking, back then async await error handling being missing in v4 led to a bunch of weird asyncHandler implementations), and still requiring a lot of things for us to harden and do, DX wise. I think it is still an ok framework or webserver for working with, and I actually recommend express for learning, but I still favour modern frameworks that provide these capabilities natively or with a smaller dep footprint. It might seem a little random to put this here but I tend to notice more mistakes relating to auth appearing in the express framework due to cognitive overload. Of course this could be a misinterpretation given that express is an insanely popular project.

TLDR: I seem to notice that devs working with express have a lot more mistakes and I think it is due to the amount of responsibility and work we need to do to make it secure.

## LLM assistance

Yes, this project was made with the help of LLMs, not because I am lazy or anything but the sheer number of notes and comments that were required to add as comment blocks was crazy. Most of the items in this repo were still done by hand.
