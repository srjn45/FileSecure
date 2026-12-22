@echo off
rem FileSecure launcher for the self-contained bundle: runs the Java runtime that ships next to it.
"%~dp0runtime\bin\java.exe" -jar "%~dp0secure.jar" %*
