"""The read-only web log viewer (``boundkeep web``, M5, spec revision 65 and §11).

``logindex`` reads the audit log and needs the standard library only; ``security``, ``app`` and
``command`` need the optional ``boundkeep[web]`` dependencies (Starlette, uvicorn).
"""
