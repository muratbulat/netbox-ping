# Contributing to NetBox Ping NG

First off, thanks for taking the time to contribute! 

## How Can I Contribute?

### Reporting Bugs

Before creating bug reports, please check the issue list as you might find out that you don't need to create one. When you are creating a bug report, please include as many details as possible:

* Use a clear and descriptive title
* Describe the exact steps which reproduce the problem
* Provide specific examples to demonstrate the steps
* Describe the behavior you observed after following the steps
* Explain which behavior you expected to see instead and why
* Include screenshots if possible

### Suggesting Enhancements

Enhancement suggestions are tracked as GitHub issues. When creating an enhancement suggestion, please include:

* Use a clear and descriptive title
* Provide a step-by-step description of the suggested enhancement
* Provide specific examples to demonstrate the steps
* Describe the current behavior and explain which behavior you expected to see instead
* Explain why this enhancement would be useful

### Pull Requests

* Fill in the required template
* Do not include issue numbers in the PR title
* Include screenshots and animated GIFs in your pull request whenever possible
* Follow the Python style guide
* Include tests when adding features
* Document new code

## Development Process

1. Fork the repo
2. Switch to the `dev` branch and make your changes there
3. Add tests if applicable
4. Submit a pull request from your fork to `dev`

This repository has two branches: `dev` for development and `main` for stable code and releases.

## Setting Up Development Environment

```bash
# Clone your fork
git clone https://github.com/muratbulat/netbox-ping.git

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -e .
``` 