.PHONY: 1D2D header kitsune clean_all

# 1D2D features with NO root
1D2D:
	$(MAKE) -f makefile.1D2D clean
	$(MAKE) -f makefile.1D2D
	$(MAKE) -f makefile.1D2D execute

# features reader
reader:
	$(MAKE) -f makefile.reader clean
	$(MAKE) -f makefile.reader
	$(MAKE) -f makefile.reader execute

# only the header of a packet
header:
	$(MAKE) -f makefile.header clean
	$(MAKE) -f makefile.header 
	$(MAKE) -f makefile.header execute

kitsune:
	$(MAKE) -f makefile.kitsune
	$(MAKE) -f makefile.kitsune clean

# to clean all the files
clean_all:
	$(MAKE) -f makefile.1D clean
	$(MAKE) -f makefile.1D2D clean
	$(MAKE) -f makefile.header clean
