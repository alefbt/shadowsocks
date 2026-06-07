import codecs

from setuptools import setup

with codecs.open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="shadowsocks",
    version="4.0.0",
    license="http://www.apache.org/licenses/LICENSE-2.0",
    description="A fast tunnel proxy that helps you bypass firewalls "
                "(Python 3 / asyncio rewrite)",
    author="clowwindy",
    author_email="clowwindy42@gmail.com",
    url="https://github.com/shadowsocks/shadowsocks",
    packages=["shadowsocks", "shadowsocks.crypto"],
    package_data={"shadowsocks": ["LICENSE"]},
    python_requires=">=3.11",
    install_requires=[],
    entry_points="""
    [console_scripts]
    sslocal = shadowsocks.local:main
    ssserver = shadowsocks.server:main
    """,
    classifiers=[
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: Implementation :: CPython",
        "Topic :: Internet :: Proxy Servers",
    ],
    long_description=long_description,
    long_description_content_type="text/markdown",
)
