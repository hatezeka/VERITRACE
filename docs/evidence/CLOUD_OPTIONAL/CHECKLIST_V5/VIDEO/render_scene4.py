import importlib.util, re, sys, io, contextlib
spec=importlib.util.spec_from_file_location("vd","/home/claude/wt-r5/product/scripts/video_demo.py"); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
d=m.Demo.__new__(m.Demo); d.a=type("A",(),{"auto":0,"records":None})()
d.pause=lambda: None
buf=io.StringIO()
with contextlib.redirect_stdout(buf): d.s4_recorded()
print(re.sub(r"\033\[[0-9;]*m","",buf.getvalue()))
