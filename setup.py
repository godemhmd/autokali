from setuptools import setup, find_packages

setup(
    name="autokali",
    version="2.0.0",
    packages=find_packages(),
    install_requires=[
        "requests",
        "rich",
        "pyfiglet", "openai"
    ],
    entry_points={
        "console_scripts": [
            "autokali=autokali.agent:main",
            "autokali-index=autokali.indexer:main",
        ],
    },
)
