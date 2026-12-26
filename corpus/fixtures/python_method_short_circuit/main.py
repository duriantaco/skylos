from providers import Primary, Secondary, collect

print(collect(source=Primary()) or collect(source=Secondary()))
