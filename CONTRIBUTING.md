# Contributing to Jailbreaker

Thank you for your interest in contributing!

## Development Workflow

1. **Fork and Clone**:
   ```bash
   git clone https://github.com/z0uz/jailbreaker.git
   cd jailbreaker
   ```

2. **Set Up Virtual Environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Run Unit Tests, Lint, and Type Checks**:
   Ensure all checks pass before submitting a pull request:
   ```bash
   pip install -r requirements-dev.txt
   python3 -m pytest --cov=src
   ruff check src tests api.py red_team.py sast_scan.py run_objective.py live_chatbot_api.py mock_chatbot_api.py complex_app.py
   python3 -m mypy
   ```

4. **Submit Pull Request**:
   - Create a feature branch (`git checkout -b feature/my-feature`).
   - Commit clean, self-contained changes.
   - Push to your fork and submit a PR against `main`.
