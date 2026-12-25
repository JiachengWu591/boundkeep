"""The content scan (M8, spec §7 and §11 "内容扫描", revision 78): documentation the agent read is
scored by the local detector ipiscan, in a child process of the daemon. It never changes a verdict:
``hint`` adds a sentence to the next question of the session, and the audit log gets a record.

``worker`` is the child: a script, never imported by the rest. ``client`` starts it, hands it the
texts and checks what it answers. ``stats`` counts what the audit log says about the last days.
"""
