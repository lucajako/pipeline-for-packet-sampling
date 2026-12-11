.PHONY: 1D 1D2D 1D2Droot header kitsune clean_all

# only 1D features with no root
1D:
	$(MAKE) -f makefile.1D clean
	$(MAKE) -f makefile.1D
	$(MAKE) -f makefile.1D execute

# 1D2D features with NO root
1D2D:
	$(MAKE) -f makefile.1D2D clean
	$(MAKE) -f makefile.1D2D
	$(MAKE) -f makefile.1D2D execute

# 1D2D features with root
1D2Droot:
	$(MAKE) -f makefile.1D2Droot clean
	$(MAKE) -f makefile.1D2Droot
	$(MAKE) -f makefile.1D2Droot execute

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
