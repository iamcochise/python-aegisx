.. AegisX documentation master file, created by
   sphinx-quickstart on Tue Dec  1 16:24:06 2026.
   You can adapt this file completely to your liking, but it should at least
   contain the root `toctree` directive.
:tocdepth: 2

========================================
AegisX — Zero-tolerance digital security
========================================

The world where HTTPS certificates were simply a recommendation is long gone.
With an increasingly interconnected, global digital reality, the authenticity,
integrity and confidentiality of data transmissions between parties is a hard
requirement — sometimes even constitutional. The :mod:`aegisx` project is an
integrated solution to build hardened systems in the digital jungle of data
theft, identity fraud and rogue AI actors.

AegisX is a modern, extensible cryptography framework built for Python
3.13 and beyond. Designed with modularity, security, and developer ergonomics
in mind, AegisX provides a powerful foundation for building secure applications,
protocols, and systems. Whether you’re implementing custom encryption schemes,
managing keys, or integrating with existing crypto libraries, AegisX offers a
clean, pluggable architecture that adapts to your needs — without sacrificing
clarity or control.


.. code-block:: bash 
   :caption: **Impatient? Run the command below in a terminal and get started immediately!**

   docker run --rm -it cochise/python-aegisx:playground

*Never run terminal commands if you do not know the exact meaning of all parameters.*

Overview
========
The AegisX project is modular by design and is implemented as a set of Python packages within the
:mod:`aegisx` namespace. For each specific use case, developers may then invoke ``pip`` to install
the relevant packages. The table below lists the packages made available by the AegisX project and
their release cycle status (draft, alpha, beta, or general availability).

+-----------------------------------------+--------------------------------------------------------+-----------------------+
| **Package**                             | **Summary**                                            |  **Status**           |
+=========================================+========================================================+=======================+
| *Core packages*                                                                                                          |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx`                           | Core protocols, bases, types and utilities.                     | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Platform support*                                                                                                       |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.backends.aws`              | Amazon Web Services (AWS) backend for cryptographic operations  | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.backends.azure`            | Microsoft Azure backend for cryptographic operations            | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.backends.google`           | Google Cloud backend for cryptographic operations               | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *JSON Object Signing and Encryption (JOSE)*                                                                              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.jwt`                   | Validation framework for JSON Web Tokens (JWT)                  | Beta         |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.jwk`                   | Generate and serialize JSON Web Keys (JWK)                      | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.jwa`                   | Specification of JSON Web Algorithms (JWA)                      | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.jose`                  | Create and use JSON Web Signature (JWS) and JSON Web Encryption | Draft        |
|                                         | (JWE)                                                           |              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Identity and Access Management (IAM)*                                                                                   |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.iam`                   | RBAC/ABAC implementation framework                              | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.ldap`                  | Lightweight Directory Access Protocol (LDAP)                    | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.oauthclient`           | Open Authorization 2.x client implementation                    | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.oauthmodels`           | :mod:`pydantic` models and types for all OAuth 2.x RFCs         | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.oauth`                 | Open Authorization 2.x server implementation                    | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.oidc`                  | OpenID Connect integration                                      | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.saml`                  | SAML (Security Assertion Markup Language)                       | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.scim`                  | SCIM (:rfc:`7644`) implementation                               | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.webauthn`              | Server-side implementation of the WebAuthn API                  | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Data integrity and confidentiality*                                                                                     |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.tsp`                   | Obtaining :rfc:`3161`/:rfc:`5816` Time Stamp Tokens (TST)       | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.emissary`              | E-mail signatures and encryption (S/MIME, OpenPGP)              | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.mtls`                  | Mutual TLS implementation                                       | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.phalanx`               | Server-side :rfc:`8188` (encryption), :rfc:`9421` (signing) and | Draft        |
|                                         | :rfc:`8120` (mutual authentication) implementation (HTTP).      |              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Blockchain*                                                                                                             |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.web3`                  | Sign Ethereum-like transactions with :mod:`aegisx.backends`     | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *General utilities*                                                                                                      |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.http`                  | A fault-tolerant HTTP client (based on :mod:`httpx`)            | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.dev`                   | Development tools                                               | Alpha        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Patterns and protocols*                                                                                                 |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.cache`                 | An abstract asynchronous (encrypted) cache base class. Also     | Stable       |
|                                         | comes with an in-memory example implementation.                 |              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.ioc`                   | :mod:`dependency_injector` integration with AegisX              | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.aorta`                 | An abstract asynchronous message publishing framework for       | Beta         |
|                                         | event-driven architectures and the command-side of CQRS         |              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Infrastructure*                                                                                                         |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.redis`                 | Implementation of :mod:`aegisx.ext.cache` with Redis            | Beta         |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.memcached`             | Implementation of :mod:`aegisx.ext.cache` with Memcached        | Beta         |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Third-party integrations*                                                                                               |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.fastapi`               | Integration with FastAPI (authentication, session management)   | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.django`                | Integration with Django (authentication)                        | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.idin`                  | *iDentificeren en INloggen* (iDIN)                              | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.yivi`                  | Yivi (formerly IRMA) integration with :mod:`aegisx.ext.oauth`   | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.ext.veriff`                | Veriff AML & KYC integration with :mod:`aegisx.ext.oauth`       | Draft        |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| *Applications*                                                                                                           |
+-----------------------------------------+-----------------------------------------------------------------+--------------+
| :mod:`aegisx.app.kms`                   | HTTP server that exposes an API to sign specific objects, such  | Draft        |
|                                         | as JWS, with authentication, semantic authorization and audit   |              |
|                                         | logging.                                                        |              |
+-----------------------------------------+-----------------------------------------------------------------+--------------+


Technical design
================
At its core, AegisX introduces a unified abstraction layer for cryptographic
operations, allowing developers to write secure code without needing to worry
about where key material resides — whether it’s on disk, in memory, stored
remotely, or managed by a hardware security module (HSM). This flexible
architecture enables seamless integration across diverse environments. AegisX
also aims to empower developers with rich, extensible support for widely used
protocols such as JOSE, OAuth 2.x/OpenID Connect, and PKIX, making it easier
to implement secure authentication, authorization, and identity management
workflows with confidence and clarity.

Release cycle
=============

Release stages
--------------

AegisX follows a structured four-phase release process for all components:

**Draft**
   All extensions and backend packages begin in the **Draft** stage. In this
   stage there is a vision, a concept, and perhaps some code artefacts. 

**Alpha**  
  Features are considered experimental and may change significantly. Alpha
  packages are suitable for exploration and early feedback but not recommended
  for production use.

**Beta**  
  To reach Beta, a package must achieve **100% test coverage**. This phase
  indicates increased stability and readiness for broader testing and
  integration, though some refinements may still occur.

  Prior to promotion to Beta, a feature freeze must be declared over the given
  package.

**General Availability (GA)**  
  GA status signifies that a package is production-ready. To qualify, it must include:

  - The top-level interface of a package is tested in ``tests/public``.
  - Security hardening tests (if applicable).
  - Fully documented public classes and methods.
  - Autogenerated documentation using Sphinx.
  - Compliance with the project's coding standards.
  - For extensions that implement a protocol, it must demonstrate compatibility with
    at least two other Python libraries that implement the same protocol (if available).

  Prior to promotion to GA, a code freeze must be declared over the given
  package.

Versioning
----------
All packages entering **GA** status **must** use `Semantic Versioning`_
to ensure clarity and predictability in their further release cycle. Each
version is expressed as ``MAJOR.MINOR.PATCH``, where breaking changes increment
the **major** version, new features that maintain backward compatibility
increment the **minor** version, and bug fixes or minor improvements increment
the **patch** version. The first generally available version is always ``1.0.0``.
New versions of that package then use ``x.x.x(a|b)[0-9]`` and increase
the minor, major or patch number accordingly (see also :pep:`440` as this
deviates from SemVer).

This versioning scheme applies to the core framework as well as all officially
maintained extensions and backends, allowing developers to confidently manage
dependencies and track changes over time.

.. _Semantic Versioning: https://semver.org


Table of Contents
=================

.. toctree::
   :maxdepth: 2

   api/index

