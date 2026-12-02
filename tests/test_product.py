import importlib.util, tempfile, unittest
from pathlib import Path
SCRIPT=Path(__file__).resolve().parents[1]/"skills/release-preflight/scripts/release_preflight.py"
spec=importlib.util.spec_from_file_location("release_preflight",SCRIPT); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_clean_temp_dir_is_never_certified(self):
  with tempfile.TemporaryDirectory() as d:
   r=m.inspect(Path(d)); self.assertFalse(r["security_certified"]); self.assertEqual(r["possible_secret_findings"],[])
