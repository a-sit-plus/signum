"""MkDocs hook: ships the hand-made social cards instead of the generated ones.

The social plugin generates a card for every page, at the path of the hand-made one. Which of the two ends up in the site
depends on the plugin's version and, up to at least mkdocs-material 9.5.40, on whether its cache is warm. This hook copies
the hand-made cards into place once all pages are built, so that they always win. It is part of the MkDocs build, not of
the Gradle build, because `mike deploy` rebuilds the site itself.
"""

import shutil
from pathlib import Path

CARDS_DIR = "assets/images/social"


def on_post_build(config, **kwargs):
    shutil.copytree(
        Path(config.docs_dir) / CARDS_DIR,
        Path(config.site_dir) / CARDS_DIR,
        dirs_exist_ok=True,
    )
