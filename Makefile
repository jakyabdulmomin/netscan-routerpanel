.PHONY: setup run requirements
setup:
	sh setup.sh
run:
	cd app && python3 app.py
requirements:
	python3 -m pip install -r requirements.txt 2>/dev/null || python3 -m pip install --break-system-packages -r requirements.txt
