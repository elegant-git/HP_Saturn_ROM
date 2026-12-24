// Turns a freshly imported HP-71B operating system ROM dump into an analysed Saturn program.
//
// 1. expands the packed 64 KB dump to one nibble per byte, so Ghidra addresses equal Saturn addresses
// 2. builds the HP-71B memory map (ROM, card reader, display and timer registers, RAM)
// 3. names HP's supported ROM entry points and the system RAM and I/O locations
// 4. reads the ROM's own tables: BASIC keywords (with their parse and decompile routines) of the main
//    table and of the mainframe's XROM 01 table, and messages
// 5. revision CDCC only: names routines that HP documented but did not support, from HP's Internal Design
//    Specification Volume II, placed in this ROM by this project (data/hp71b/hp71b_cdcc_ids_names.csv)
// 6. traces the machine code from all of these, telling code from inline tables, and makes functions
//
// 7. version 2CDCC: names the other functions from data/inferred/hp71b_cdcc_inferred_names.csv (HP71LabelInferred.java)
//
// Import the ROM as "Raw Binary" with language "Saturn", answer No to "analyze now?", run this.
// Headless: -noanalysis -postScript HP71SetupROM.java
//
// Names and addresses come from the list "HP71 Entry Points" (hp71ep.a).  The names kw_*, MSG_*, LEXTBL,
// XLEXTBL and MSGTBL are this script's own.  The IDS names are HP's, but their addresses in this ROM are
// this project's work: each one has a comment with the evidence and its confidence, and the tag "IDS".
//
// SPDX-License-Identifier: MIT (names from HP's list: see THIRD_PARTY.md)
//
//@category HP71
//@menupath Tools.HP71.Set up ROM

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.math.BigInteger;
import java.util.*;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import generic.jar.ResourceFile;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

public class HP71SetupROM extends GhidraScript {

	// HP's supported ROM entry points: address name
	static final String ENTRIES = """
		00000 COLDST; 0000F INTRPT; 000DB INTR50; 002FD MAINLP; 00338 MAIN05; 0037E MAIN30; 00510 ATNCLR; 00526 PWROFF; 0056D DSLEEP
		005E2 SHUTDN; 00665 LCDINI; 006C2 SLEEP; 006CD LSLEEP; 00721 CKSREQ; 00774 KYDN?; 00785 R1REV; 0079B ASCII; 00C9B FGTBL
		00CF7 DEBNCE; 00D4D KEYSCN; 010EE POPBUF; 01154 FLDEVX; 011CE FILFIL; 0126B FLADDR; 01299 D1@AVS; 012A5 MEMCKL; 012C7 CHKmem
		01308 MOVE*M; 0133C MVMEM+; 013F7 RPLLIN; 01435 OBCOLL; 01494 AVS=D0; 014A6 RST2<R; 014A8 RSTK<R; 014DB R<RST2; 014DD R<RSTK
		01531 ALINFO; 0153B SALLOC; 01571 SNAPRS; 01578 SNAPR*; 015A7 SNAPSV; 015EC SRLEAS; 01627 CMDPR"; 01654 CMD1ST; 01672 CMDS20
		0168F CMOSTV; 01693 CMDFND; 016D1 CMDINI; 01751 MAKEBF; 01898 BLDDSP; 0189C BLDLCD; 019BC BLDBIT; 01ADA DSPUPD; 01BBA GETMSK
		01C01 AVM2DS; 01C08 BF2DS+; 01C0E BF2DSP; 01C3C DSPCHC; 01C3E DSPCHA; 020B6 DSPCL?; 0212E SCRLLR; 02296 CRLFOF; 0229E CRLFND
		022A2 CRLFSD; 022B9 SCNRT; 023C1 ESCSEQ; 023E0 FINDD0; 023E3 FINDA; 02426 TBLJMC; 0242A TBLJMP; 02443 DSPRST; 02617 LNPEXT
		02620 LINEP; 02626 LINEP+; 02634 LINEP*; 027EA LNEP66; 029F6 GOSUBp; 029F6 GOTOp; 02A04 LBLINP; 02A07 LINP; 02A0D LBLNIF
		02A6E FIXP; 02A7A EOLCKR; 02A7E EOLCK; 02A92 EOLCK8; 02AC6 DELAYp; 02B7B ONP40; 02C26 WRDSC+; 02C2A WRDSCN; 02CDF OUT1T+
		02CE5 OUTBY+; 02CE8 OUTBYT; 02CEB OUT1TK; 02CFD OUT2TC; 02CFF OUT2TK; 02D12 OUT3TC; 02D15 OUT3TK; 02D28 OUTNIB; 02E2B SYNTXe
		02E35 IVEXPe; 02E3F IVPARe; 02E5C MSPARe; 02E66 IVVARe; 02E70 ILCNTe; 02E81 EXCHRe; 02E8B QUOEXe; 02E95 PRNEXe; 02F02 FSPECe
		02F08 PARERR; 03035 REST*; 03047 D1C=R3; 03060 OAGNXT; 03064 GNXTCR; 03172 RESPTR; 0323B READP5; 0328F DECP; 032AA COMCKO
		032AE COMCK+; 03356 #CK; 03455 NXTP; 0350E VARP; 03526 R3=D10; 035A4 DISPP; 03628 USINGp; 0366A ARRYCK; 03690 NUMC++
		03696 NUMC+O; 0369D NUMCK; 036BA STRGCK; 036CD COMCK; 036F3 OUTLIT; 03709 OUTLI1; 0373E OUTVAR; 0379D STRNGP; 0389C CALLP
		03A03 ADDP; 03CC5 FSPECp; 03E71 FLTYPp; 03E9C FILEP; 03E9F LABELP; 03EFC FILEP1; 03F00 FILEP-; 03F07 FILEP+; 03F0F FILEP!
		03F66 CATC++; 03F69 CATCH+; 03F70 CATCHR; 03FB8 CNVWUC; 03FBC CVUCW; 03FD9 EXPPAR; 03FDC EXPPLS; 03FE3 EXPP10; 041C1 P1-10
		04468 SE1-10; 0450F ACCEPT; 0467E CONCOM; 04827 CLRPRM; 048E6 NTOKNL; 0493B NTOKEN; 04A49 PRESCN; 04A4C RESCAN; 04BC4 VRIABL
		04BEF ALLDUN; 04C01 LEAVE; 04C0E D=WORD; 04C40 SCAN; 04D18 NUMSCN; 04F5E LDCEXT; 04F69 LDCOMP; 04F6F LDCM10; 04F72 LDSST1
		04F9E LDSST2; 05047 RELJMP; 05060 LDCSET; 05067 D0=OBS; 05079 GTEXT; 05112 LIN#D+; 05115 LIN#DC; 05122 LIN#AU; 0514E ASCICK
		05178 ARYDC; 05192 GTXT++; 05199 GTEXT+; 051A5 GTEXT1; 051C1 BLNKCK; 05280 DSTRDC; 052EC EOLXC*; 052FC DEFADC; 052FC TRACDC
		05300 OUTEL1; 05303 OUTELA; 0537C VARDC; 05402 EOLDC; 05405 EOLXCK; 05421 OUTC15; 05423 OUTNBC; 05426 OUTNBS; 05450 DISPDC
		05450 PRNTDC; 05470 DROPDC; 05493 FIXDC; 05501 ONDC20; 0552E GOTODC; 05702 LABLDC; 05745 PURGDC; 05759 FILDC*; 057F6 SKIPDC
		05839 LISTDC; 05922 EXPRDC; 0592E EXDCLP; 05FF4 HXDASC; 061E0 ARITH; 0623D QUOTCK; 06435 CATEDT; 06746 CAT$20; 06828 PCEXPR
		06832 RSTD0; 06841 PRT#DC; 068D4 CAT$83; 068D7 CAT$90; 06902 FTYPDC; 06B17 PRPSND; 06BEE GETPRO; 06BF5 GETPR+; 06BFB GETPR1
		06C27 LSTLEN; 06F1D FILSK+; 07437 BSCEXC; 0743A BSCEX2; 074E7 RUNRT1; 074EA RUNRTN; 074ED ERRRTN; 075CF BSCEXT; 0764B ENDBIN
		0769A ENDALL; 076AD CK"ON"; 076EE RDCHD+; 076F0 RDCHDR; 076FD RDHDR1; 07716 GETST*; 07726 GETSTC; 07728 GETST-; 0773E BASCHK
		07741 BASCHA; 07786 FINDLB; 077E7 LBLNAM; 07810 BLNC+; 07818 BLANKC; 0782C FCHLBL; 07870 COMPL#; 07887 CPL#10; 078DF PFINDL
		078E2 PFNDZL; 07999 NULLP; 079E9 GOSUB; 079FA GOTO; 07B65 UPDPCC; 07B93 PRSC00; 07C12 CHAIN+; 07C1C CHAIN-; 08008 ONTIMR
		08133 XMTADR; 08195 MTADDR; 081A1 MTADR+; 08269 COPYu; 08457 SVINF+; 0845A SVINFO; 0846B RDINFO; 084C4 CRETF+; 085DD WFTMDT
		08631 EXCAD+; 089FF LNSKP-; 08A05 LINSKP; 08A48 NXTSTM; 08A6B TKSCN+; 08A99 TKSCN7; 08AA7 EOLSCN; 08AB1 EOLSN5; 08B8F KEYMRG
		08C7F PSHSTK; 08C85 PSHSTL; 08CB8 KEYFND; 08D2C KEYDEL; 08D92 GTKYCD; 08D9B GTKYC+; 08E9A GTKY54; 08F0B PSHMCR; 08F0D PSHUPD
		08F13 PSHGSB; 08F3E POPUPD; 08F55 POPSTK; 08FF2 RTNX10; 09083 CORUPT; 090DF STMBUF; 090E7 STMBCL; 0915B SCOPCK; 091FB COLLAP
		09393 MFERR; 0939A BSERR; 0939E MFERRS; 093BC MFWRN; 093C3 MFWRQ8; 093C5 MFWRNQ; 093F1 MFERR*; 0940D MFERsp; 0944D MEMERR
		0944F MEMERX; 0945B MEMER*; 0962C MFER42; 09656 DONNA; 096C1 CURSRT; 09708 AVS2DS; 09716 DSPCNO; 0971F DSPCNB; 09721 DSPCNA
		09723 DSPBUF; 0979D LXFND; 09806 ERRM$f; 0982C D0ASC+; 09833 D0ASCI; 099AB TBMSG$; 09B2C D0=AVS; 09B37 D0=PCA; 09B76 FILXQ^
		09B95 FILXQ$; 09E9E PDEV; 09F2D FSPECx; 09F63 FINDF+; 09F77 FINDF; 09FB0 FILEF; 0A146 PRGFMF; 0A533 EDITWF; 0A5A5 EDIT80
		0A5F7 RAMROM; 0A60B CURDVC; 0A611 LOCADR; 0A652 RFAD--; 0A659 RFAD-I; 0A66E RFUPD+; 0A6AE FORUPD; 0A6FB RFAD++; 0A702 RFAD+I
		0AA81 CKSUM2; 0AA83 R2REV; 0AC3E LIMITS; 0AC50 DPVCTR; 0AD6B GETDIM; 0AD9D SPACE; 0ADAF PREP; 0AE2D NORDIM; 0AE39 DMNSN
		0B375 PRMCHN; 0B3A5 NXPRMP; 0B3B0 NXPR10; 0B46A FRange; 0B584 DATLEN; 0B5A7 ARYELM; 0B61B ARYSIZ; 0B747 BIG; 0B75D HUGE
		0BC84 OUTRES; 0BC8C POP2N; 0BD15 CNFLCT; 0BD1C POP1N; 0BD31 REVPOP; 0BD38 POP1S; 0BD54 MPOP2N; 0BD58 POP2N+; 0BD8D MPOP1N
		0BD91 POP1N+; 0BD98 SIGCHK; 0BF19 ARGERR; 0C327 SUBONE; 0C330 ADDONE; 0C33E 1/X15; 0C35F AD2-12; 0C363 AD2-15; 0C366 AD15M
		0C369 AD15s; 0C372 ADDF; 0C432 MP2-12; 0C436 MP1-12; 0C43A MP2-15; 0C440 MP15S; 0C446 MULTF; 0C486 SHF10; 0C4A8 DV2-12
		0C4AC DV15M; 0C4AC DV2-15; 0C4B2 DV15S; 0C4B8 DIVF; 0C534 SQR15; 0C553 SQR17; 0C5C3 SQR70; 0C607 INF*0; 0C65F INVNaN
		0C697 XYEX; 0C6BF SPLITA; 0C6F4 CLRFRC; 0C70E FRAC15; 0C739 IF12A; 0C73D INFR15; 0C796 MOD15; 0C934 SPLTAC; 0C940 SPLITC
		0C994 uRES12; 0C9BD uRESNX; 0C9C1 uRESXT; 0C9CF uRND>P; 0C9D5 RND12+; 0CA73 OVFL; 0CAB1 RNDNRM; 0CB2F HTRAP; 0CBC9 HNDLFL
		0CC17 MESSG; 0CD03 FINITA; 0CD0F FINITC; 0CD44 LN1+15; 0CD51 LN1+XF; 0CD7D LN12; 0CD81 LN15; 0CD9C LN30; 0CF48 EX-115
		0CF5A EXP15; 0CF7F DXP100; 0D1AE LGT15; 0D274 YX2-12; 0D27A YX2-15; 0D3C0 FNPWDS; 0D3D9 STAB1; 0D3E7 EXAB1; 0D3F5 RCCD1
		0D400 STAB2; 0D40E EXAB2; 0D41C RCCD2; 0D427 STCD2; 0D435 uTEST; 0D476 TST12A; 0D47A TST15; 0D52D BIASA+; 0D540 BIASC+
		0D553 MSN12; 0D557 MSN15; 0D590 CLASSA; 0D5C6 EX12; 0D5CA EX15M; 0D5CE EX15S; 0D5DF EXF; 0D629 SQRSAV; 0D633 ORXM; 0D63C ORSB
		0D641 SETSB; 0D64E SAVGSB; 0D65B ORGSB; 0D663 SAVEXM; 0D66E SAVESB; 0D67B ARG12; 0D67F ARG15; 0D6A4 ARGF; 0D716 SIN12
		0D71A SIN15; 0D721 COS12; 0D725 COS15; 0D72F TAN12; 0D733 TAN15; 0D749 IVARG; 0DA11 TRC90; 0DAA1 PI/4; 0DAA3 GETCON
		0DAB2 GETVAL; 0DACE MAKE1; 0DADD DBLSUB; 0DAFC DBLPI4; 0DB38 TWO*; 0DB46 SHFLAC; 0DB51 SHFRAC; 0DB5F SHFRBD; 0DB77 PI/2
		0DB7A PI/2D; 0DB8D FLIP8; 0DB9C FLIP10; 0DBAB FLIP11; 0DBBE ATAN15; 0DBC8 ASIN12; 0DBCC ASIN15; 0DBD3 ACOS12; 0DBD7 ACOS15
		0DBE3 BRT30; 0DC15 BRTF; 0E19A SB15S; 0E19D AD15S; 0E1EE uRESD1; 0E289 VARNBR; 0E28D VARNB-; 0E551 GETSA; 0E62B SPLTAX
		0E636 SIGTST; 0E72B FAC15S; 0E757 FCSTRT; 0E8EB ARGPR+; 0E8EF ARGPRP; 0E8FD POP1R; 0E90C ARGSTA; 0E910 ARGST-; 0E920 IVAERR
		0E92C STSCR; 0E954 RCSCR; 0E981 RCLW1; 0E983 RCL*; 0E9BE RCLW2; 0E9C4 RCLW3; 0EA6E BEEP; 0EB40 BP+C; 0EBEB TONE; 0EC5A CHIRP
		0EC6E IDIVA; 0EC7B IDIV; 0ECAF HEXDEC; 0ECB4 HXDCW; 0ECBB MPY; 0ECDC DCHXW; 0ED0A ASRW5; 0ED0D ASRW4; 0ED10 ASRW3; 0ED1B ASLW5
		0ED1E ASLW4; 0ED21 ASLW3; 0ED2C CSRW5; 0ED2F CSRW4; 0ED32 CSRW3; 0ED3D CSLW5; 0ED40 CSLW4; 0ED43 CSLW3; 0F01F SETFMT
		0F09A STRHDR; 0F178 EXPEX-; 0F182 EXPEX+; 0F186 EXPEXC; 0F1DD TRMNTR; 0F216 FNRTN1; 0F219 FNRTN2; 0F235 FNRTN3; 0F238 FNRTN4
		0F23C EXPR; 0F281 RECALL; 0F484 READIN; 0F4B7 RECADR; 0F4CF ADRSUB; 0F527 ADDRSS; 0F52B ADRS40; 0F551 ADRS50; 0F563 FIND
		0F567 ADRS80; 0F579 CHNHED; 0F5C5 RSTST; 0F5E0 ASNMNT; 0F5F8 STORE; 0F6B3 STRASN; 0F7B0 DEST; 0F953 BASE; 0F96C SHRT
		0F99B INTGR; 0FA35 SVTRC; 0FE59 TRFROM; 0FE7B TRTO+; 0FF5F PEDIT; 0FF62 PEDITD; 0FF70 PEDITM; 0FFDE FINDLR; 0FFE4 FINDL
		0FFFD FINDL0; 10031 NXTLIN; 10059 CURBOT; 10063 CURTOP; 1009A CURSRU; 100A4 CURSRD; 10108 DCPLIN; 1010F DSPLI+; 10127 DSPLIN
		10192 ISRAM?; 10212 CONF; 10407 MSIZE; 1040A MSIZE+; 109AC CNFFND; 10DDF LEXBF+; 10FDE ROMCHK; 10FE4 ROMCK5; 1102F ROMFND
		11059 FTYPF#; 11093 FTBSCH; 110C3 FASCFD; 11365 REWIND; 11427 GETCH#; 11457 FIBADR; 11478 FIBAD-; 115A7 CREATE; 11664 CRFSB-
		116C1 CRTF; 1188E IOFSCR; 118BA I/OFND; 118C1 IOFND0; 118FF I/ORES; 11920 I/OCON; 11979 I/OCOL; 1197B I/OAL+; 1197D I/OALL
		11A0F I/OEX2; 11A11 I/OEXP; 11A41 I/ODAL; 11B06 OPENF; 11CEE WRTFIB; 12087 CLOSEF; 120E4 CLOSEA; 12132 FIBOFF; 12198 PUGFIB
		1232D POLLD+; 12337 POLL; 1250A FPOLL; 1257D ALMSRV; 125B2 CMPT; 12825 ADJN; 1289A ADJA; 128B0 EXACT; 1290D SETALM
		12917 SETALR; 12AE2 RJUST; 130DB YMDHMS; 130E5 YMDH01; 13158 SETTMO; 13229 TODT; 13252 SECHMS; 13274 HMSSEC; 13304 YMDDAY
		13335 DAYYMD; 13407 DAY2JD; 13571 UPDANN; 135FA SFLAGS; 13601 SFLAGC; 13608 SFLAGT; 1364C SFLAG?; 1365E GTFLAG; 136CB RNDAHX
		138B5 WSTRFX; 1396F WRTSTR; 139C4 WRTNUM; 13A1F RDLNAS; 13A2F RDBYTA; 13A32 D0+2RD; 13A73 WRBYTC; 13AC5 D0=FIB; 13B08 BACK3B
		13B0A BACK2B; 13B0C BACK1B; 13C67 UPCPOS; 13D6D CHKEOL; 13DA1 MFLG=0; 13E21 D1MST+; 13E58 NXTVA-; 14636 GTPTRS; 14670 GTPTRX
		1470C STKVCT; 147E8 NXTADR; 148AC NXTELM; 14C2E STRHED; 14C80 RCURON; 14C8A NOSCRL; 14C99 CHEDIT; 14E11 KEYRD; 15147 VIEWD1
		151C7 CURSRR; 151CF CURSRL; 151D7 CURSFR; 151DF CURSFL; 151E7 BCKSPC; 15255 IN/REP; 15275 -LINE; 1527D -CHAR; 152A7 CNVUCR
		152AA CONVUC; 152BA RPTKY; 153A9 CKSUM3; 153AB R3REV; 155ED STKCMD; 15977 REDUCE; 161AF NRMCON; 16279 BLDCON; 16B84 TRSFMu
		1702F TFHDLR; 17148 HEXASC; 1721D LOCFIL; 172F3 STATRS; 1732F STATSV; 17359 PURGEF; 1737E ?PRFIL; 17380 ?PRFI+; 173FF RDBAS
		17489 RDTEXT; 17518 READNB; 1752B WRITNB; 17687 OBEDIT; 1799B RPLSBH; 17A24 SWPBYT; 17CC6 RDATTY; 17DC1 SENDEL; 17DE3 SENDIT
		17DFA SEND20; 17E15 SENDWD; 17E1F SNDWD+; 17EA3 DPART2; 17EF8 DPART3; 17F37 PRINT*; 18097 PART3; 18115 PUTRES; 18149 STR$SB
		1815C STR$00; 181B7 ADHEAD; 18504 STKCHR; 18534 CKINF-; 18542 CKINFO; 185DB DSP$00; 1864D GETAVM; 18651 D1=AVE; 18663 BF2STK
		187E8 EXCPAR; 18A1E REPROM; 18A3A FINLIN; 18B20 ZERBUF; 18B49 INPOFF; 18BB8 AVE=D1; 18BBB AVE=C; 18D8C CALBIN; 18DAE CALL
		1954E D1MSTK; 1955D D1FSTK; 195A8 ENDSUB; 196D3 MANSTK; 1A076 GETCNT; 1A085 GETNAM; 1A0A1 FNDFCN; 1A44E XXHEAD; 1A460 D=AVMS
		1A476 D=AVME; 1A72C CLLINK; 1A753 RENSUB; 1A9AC EXPSKP; 1AC04 KEYNAM; 1ACA8 KEY$; 1AD8F VAL00; 1AE61 VALCHK; 1AF01 MGOSUB
		1AF5D STRALL; 1AFBF RCLALL; 1B01F RND-12; 1B076 DRANGE; 1B07C RANGE; 1B098 MEMBER; 1B0A1 HASH1; 1B0A3 HASH2; 1B0AF WIPOUT
		1B0B2 STUFF; 1B0EE MOVEDM; 1B0F4 MOVED0; 1B0FA MOVEDA; 1B101 MOVED1; 1B104 MOVED2; 1B106 MOVEDD; 1B109 MOVED3; 1B15C MOVEUM
		1B162 MOVEU0; 1B168 MOVEUA; 1B16F MOVEU1; 1B172 MOVEU2; 1B174 MOVEU4; 1B177 MOVEU3; 1B1C7 STRTST; 1B1EF STREQL; 1B223 DCHXF
		1B223 FLTDH; 1B2D0 DCHX=C; 1B2D2 DECHEX; 1B31B HDFLT; 1B322 FLOAT; 1B349 A-MULT; 1B38E REV$; 1B3DB POPMTH; 1B405 POPSTR
		1B415 CSLC9; 1B415 CSRC7; 1B418 CSLC10; 1B418 CSRC6; 1B41B CSLC11; 1B41B CSRC5; 1B41E CSLC12; 1B41E CSRC4; 1B421 CSLC13
		1B421 CSRC3; 1B424 CSLC14; 1B424 CSRC2; 1B427 CSLC15; 1B427 CSRC1; 1B42C CSLC8; 1B42C CSRC8; 1B42F CSLC7; 1B42F CSRC9
		1B432 CSLC6; 1B432 CSRC10; 1B435 CSLC5; 1B435 CSRC11; 1B438 CSLC4; 1B438 CSRC12; 1B43B CSLC3; 1B43B CSRC13; 1B43E CSLC2
		1B43E CSRC14; 1B441 CSLC1; 1B441 CSRC15; 1B446 USING; 1B508 USG*10; 1B535 IMentr; 1B669 CkLoop; 1B66D CkLpNC; 1B864 BOPNM-
		1B88F IMinit; 1B989 IMerr; 1B9FA SetAVM; 1BA0D CSL9R0; 1BA21 IMD0-2; 1BA2D IMD0+2; 1BA3C D12R0A; 1BA4F BACK; 1BA58 IMoffs
		1BA66 BldIMA; 1BA68 BldIMG; 1BA6A BldIM+; 1BA84 PRSsc+; 1BA88 PRSscn; 1BAAB IMGxq1; 1BB9C IMxq27; 1BBCE USst03; 1BBD4 USst05
		1BC0B USGch-; 1BC15 USGch+; 1BC63 USGrst; 1BD12 USnm05; 1C02D NwOFFS; 1C040 ENDIMG; 1C050 RCVOFS; 1C053 C+A2D1; 1C086 GetEXP
		1C0FF TstEnd; 1C14B USloop; 1C177 DCRMNT; 1C2F7 NXTEXP; 1C346 COUNTC; 1C3C7 GDISP$; 1C578 SAVD1; 1C587 SAVD0; 1C596 RSTD1
		1C5A5 ADDRCK; 1C879 FILCRD; 1CDEE CHKSUM; 1CFAC TRKDON; 1D21D CRDFIL; 1DAEF FNDCLR; 1DBA6 CKSUM4; 1DBA8 R4REV; 1EE9F LXTXTT
		1FD22 KEYCOD
		""";
	// I/O registers and system RAM, plus uMODES: a ROM routine that the list names among its non-entry symbols
	static final String RAM = """
		2C000 CR; 2E100 ANNAD1; 2E101 ANN1.5; 2E102 ANNAD2; 2E104 DD3ST; 2E160 DD3END; 2E1F8 TIMER3; 2E1FF DD3CTL; 2E200 DD2ST
		2E260 DD2END; 2E2F8 TIMER2; 2E2FF DD2CTL; 2E300 DD1ST; 2E34C ANNAD3; 2E34C DD1END; 2E34E ANNAD4; 2E350 ROWDVR; 2E3F8 TIMER1
		2E3FE DCONTR; 2E3FF DD1CTL; 2F400 INTR4; 2F410 INTA; 2F420 INTB; 2F430 INTM; 2F438 CMOSTW; 2F43C VECTOR; 2F441 ATNDIS
		2F442 ATNFLG; 2F442 OFFFLG; 2F443 KEYPTR; 2F444 KEYBUF; 2F462 KCOLD; 2F462 KEYSAV; 2F463 KCOLC; 2F464 KCOLB; 2F465 KCOLA
		2F466 KCOL9; 2F467 KCOL8; 2F468 KCOL7; 2F469 KCOL6; 2F46A KCOL5; 2F46B KCOL4; 2F46C KCOL3; 2F46D KCOL2; 2F46E KCOL1
		2F46F KCOL0; 2F470 DISINT; 2F471 WINDST; 2F473 WINDLN; 2F475 DSPSTA; 2F47B ESCSTA; 2F47C FIRSTC; 2F47E CURSOR; 2F480 DSPBFS
		2F540 DSPBFE; 2F540 DSPMSK; 2F558 MAINST; 2F55D CURRST; 2F55D UPD1ST; 2F562 PRGMST; 2F567 PRGMEN; 2F56C CURREN; 2F571 IOBFST
		2F571 MAINEN; 2F576 CLCBFR; 2F576 IOBFEN; 2F57B RFNBFR; 2F580 RAWBFR; 2F585 CLCSTK; 2F58A SYSEN; 2F58F OUTBS; 2F594 AVMEMS
		2F599 AVMEME; 2F599 MTHSTK; 2F599 TASTK; 2F599 UPD1EN; 2F59E FORSTK; 2F59E SAVSTK; 2F59E TFORN; 2F5A3 GSBSTK; 2F5A3 TGSBS
		2F5A8 ACTIVE; 2F5AD CALSTK; 2F5B2 RAMEND; 2F5B7 PRMPTR; 2F5BE CHNLST; 2F674 DSPCHX; 2F674 UPD2ST; 2F679 PCADDR; 2F67E CNTADR
		2F683 ERRSUB; 2F688 ERRADR; 2F68D ONINTR; 2F692 DATPTR; 2F697 TMRAD1; 2F69C TMRAD2; 2F6A1 TMRAD3; 2F6A6 TMRIN1; 2F6A6 UPD2EN
		2F6AE TMRIN2; 2F6B6 TMRIN3; 2F6BE STSAVE; 2F6C1 LDCSPC; 2F6C6 INBS; 2F6CB AUTINC; 2F6CF LEXPTR; 2F6D4 CMDPTR; 2F6D4 INADDR
		2F6D9 SYSFLG; 2F6DC DSPFMT; 2F6DD DSPDGT; 2F6E9 FLGREG; 2F6F9 INXNIB; 2F6F9 TRPREG; 2F6FA UNFNIB; 2F6FB OVFNIB; 2F6FC DVZNIB
		2F6FD IVLNIB; 2F6FE RNSEED; 2F70D NXTIRQ; 2F719 ALRM1; 2F725 ALRM2; 2F731 ALRM3; 2F73D ALRM4; 2F749 ALRM5; 2F755 ALRM6
		2F761 PNDALM; 2F763 TIMOFS; 2F76F TIMLST; 2F77B TIMLAF; 2F787 TIMAF; 2F78D IS-DSP; 2F78D IS-TBL; 2F794 IS-PRT; 2F79B IS-INP
		2F7A2 IS-PLT; 2F7A9 MBOX^; 2F7AC LOOPST; 2F7AD STATAR; 2F7B0 TRACEM; 2F7B1 DSPSET; 2F7B2 LOCKWD; 2F7C2 RESREG; 2F7E4 ERR#
		2F7E8 CURRL; 2F7EC ERRL#; 2F7F0 SNAPBF; 2F81F RSTKBp; 2F820 RSTKBF; 2F870 MLFFLG; 2F871 LBLIN#; 2F871 S-R0-0; 2F871 STMTR0
		2F876 S-R0-1; 2F87B S-R0-2; 2F880 S-R0-3; 2F881 S-R1-0; 2F881 STMTR1; 2F886 S-R1-1; 2F88B S-R1-2; 2F890 S-R1-3; 2F891 STMTD0
		2F896 STMTD1; 2F89B F-R0-0; 2F89B FUNCR0; 2F8A0 F-R0-1; 2F8A5 F-R0-2; 2F8AA F-R0-3; 2F8AB F-R1-0; 2F8AB FUNCR1; 2F8B0 F-R1-1
		2F8B5 F-R1-2; 2F8BA F-R1-3; 2F8BB FUNCD0; 2F8C0 FUNCD1; 2F8C5 TRFMBF; 2F901 SCRST0; 2F901 SCRTCH; 2F941 SCREX0; 2F946 SCROLT
		2F948 DELAYT; 2F94A NEEDSC; 2F94B PRMCNT; 2F94D DPOS; 2F94F DWIDTH; 2F951 SCREX1; 2F956 PPOS; 2F958 PWIDTH; 2F95A EOLLEN
		2F95B EOLSTR; 2F961 SCREX2; 2F966 SCRPTR; 2F967 DEFADR; 2F96F CHN#SV; 2F971 SCREX3; 2F976 MAXCMD; 2F977 CSPEED; 2F97C ERRLCH
		2F97D TERCHR; 2F97F HPSCRH; 2F986 RESERV; 2F9E6 CONFST; 0BDB1 uMODES
		""";
	// poll process numbers, used after calls to POLL, FPOLL and POLLD+
	static final String POLLNUM = """
		00 pVER$; 01 pDEVCp; 02 pFILDC; 03 pFILXQ; 04 pFSPCp; 05 pFSPCx; 06 pCAT; 07 pCAT$; 08 pCOPYx; 09 pCREAT; 0A pDIDST; 0B pFPROT
		0C pLIST; 0D pMERGE; 0E pPRTCL; 0F pPRTIS; 10 pPURGE; 11 pRNAME; 12 pENTER; 17 pFINDF; 18 pRDCBF; 19 pRDNBF; 1A pWRCBF
		1B pKYDF; 1C pWTKY; 1D pIMXQT; 1E pIMCHR; 1F pIMXCH; 20 pIMbck; 21 pIMcpi; 22 pIMcpw; 23 pCRT=8; 24 pWCRD8; 25 pEOFIL
		26 pPRIN#; 27 pREAD#; 28 pSREC#; 29 pCURSR; 2A pDATLN; 2B pEDIT; 2C pFASCH; 2D pFTYPE; 2E pLIST2; 2F pMRGE2; 30 pRUNft
		31 pRUNnB; 32 pPRGPR; 33 pCRDAB; 34 pRCRD; 35 pWCRD; 36 pCALRS; 37 pCALSV; 38 pCMPLX; 39 pREN; 3A pRTNTp; 3B pTIMR#; 3C pTRFMx
		3D pFNIN; 3E pFNOUT; EF pTRANS; F0 pTEST; F1 pMEM; F2 pERROR; F3 pWARN; F4 pPARSE; F5 pBSCen; F6 pBSCex; F7 pZERPG; F8 pExcpt
		F9 pSREQ; FA pMNLP; FB pCONFG; FC pPWROF; FD pDSWKY; FE pDSWNK; FF pCLDST
		""";
	// tokens
	static final String TOKENS = """
		02 INT12; 03 INT11; 04 INT10; 05 INT9; 06 INT8; 07 INT7; 08 INT6; 09 INT5; 0A INT4; 0B INT3; 0C INT2; 0E LBLRF; 0F LINE#
		10 BIG; 11 SMALL; 12 FLT12; 13 FLT11; 14 FLT10; 15 FLT9; 16 FLT8; 17 FLT7; 18 FLT6; 19 FLT5; 1A FLT4; 1B FLT3; 1C FLT2; 1D FLT1
		2D SVAR; 5A Z; 60 ADIG0; 61 ADIG1; 62 ADIG2; 63 ADIG3; 64 ADIG4; 65 ADIG5; 66 ADIG6; 67 ADIG7; 68 ADIG8; 69 ADIG9; 6A IP; 6B FP
		6C MAXRL; 6D RMD; 6E RAD; 6F DEG; 70 INF; 71 EPS; 72 CEIL; 73 KEY$; 74 MOD; 75 ERRL; 76 ERRN; 77 DATE; 78 DATE$; 79 PI
		7A CMPLX; 7B TIME; 7C FN; 7D ARRAY; 7E DMYAR; 7F RES; 80 ^; 81 NOT; 82 -; 83 *; 84 /; 85 %; 86 DIV; 87 +; 89 &; 8A RELOP
		8B AND; 8C EXOR; 8D OR; 90 LOG; 91 LN; 92 SQR; 93 LOG10; 94 EXP; 95 TIME$; 96 SIN; 97 COS; 98 TAN; 99 ASIN; 9A ACOS; 9B ATAN
		9C INT; 9D MEAN; 9E SDEV; 9F PREDV; A0 RND; A1 SGN; A2 ABS; A3 NUM; A4 CHR$; A5 VAL; A6 STR$; A7 ISUB$; A8 FACT; A9 LEN
		AA LPRP; AB UPRC$; AC MIN; AD MAX; AE IVL; AF OVF; B0 UNF; B1 DVZ; B2 INX; B3 XFN; B4 FFN; B5 COPY; B6 LR; B7 DELET; B8 EDIT
		B9 DEF; BA ENDDF; BB LIST; BC REAL; BD NAME; BE DSTRY; BF LINPT; C0 LET; C1 SUB; C2 ENDSB; C3 FOR; C4 LITRL; C4 NEXT; C5 DISP
		C6 DATA; C7 READ; C8 FETCH; C9 INPUT; CA INTEG; CB SHORT; CC DIM; CD PRINT; CE STAT; CF KEYS; D0 CARD; D1 PORT; D2 MAIN
		D3 DEGRE; D4 RDIAN; D5 ADD; D6 DELAY; D7 PAUSE; D8 WAIT; D9 STOP; DA END; DB RETRN; DC GOSUB; DD GOTO; DE RESTR; DE RFILE
		DF IF; E0 ON; E1 CVAL; E1 OFF; E2 COLON; E2 USER; E3 ERROR; E4 TIMER; E5 KEY; E6 REM; E7 IS; E8 BEEP; E9 BASE; EA TRACE
		EB PURGE; EC CAT; ED OPT'N; EE AUTO; EF XWORD; F0 EOL; F1 COMMA; F2 IN; F2 SEMIC; F3 PRMST; F3 TO; F4 @; F4 EXTIF; F4 THEN
		F5 ELSE; F6 LBLST; F6 STEP; F7 TAB; F8 ALL; F8 PRMEN; F9 CALL; FA CFLAG; FB SFLAG; FC !; FD USING; FE RUN; FF IMAGE
		""";
	/** Entry points that are tables or constants rather than code. */
	static final Set<String> DATA = Set.of("R1REV", "R2REV", "R3REV", "R4REV", "CKSUM2", "CKSUM3", "CKSUM4", "CHKSUM",
		"FGTBL", "LXTXTT", "ASCII", "KEYCOD", "CMDPR\"", "RCURON");
	/** Routines that do not come back to their caller. */
	static final Set<String> NORETURN = Set.of("MFERR", "BSERR", "MFERRS", "MFERR*", "MFERsp", "MEMERR", "MEMERX", "MEMER*", "ARGERR", "IVAERR", "SYNTXe", "IVEXPe", "IVPARe", "MSPARe", "IVVARe", "ILCNTe", "EXCHRe", "QUOEXe", "PRNEXe", "FSPECe", "PARERR", "NXTSTM", "CORUPT");
	/** Error exits that take the message number in C. */
	static final Set<String> ERRORS = Set.of("MFERR", "BSERR", "MFERRS", "MFERR*", "MFERsp");

	static final int TEXT = 0x1EE9F, LEX = 0x1E59F, MSG = 0x1F3EA, END = 0x20000;
	/** The keyword table of the mainframe's own XROM 01 (RENAME, POKE, CAT$ ...): revision CDCC. */
	static final int TEXT2 = 0x1E09F, LEX2 = 0x1DD63;

	byte[] nib;
	TreeMap<Integer, List<String>> entry = new TreeMap<>(), ramName = new TreeMap<>();
	Map<String, Integer> addr = new HashMap<>();
	Map<Integer, String> pollName = new HashMap<>(), token = new HashMap<>(), message = new TreeMap<>();
	AddressSpace ram;
	Listing lst;
	ReferenceManager rm;

	int val(int a, int n) { int v = 0; for (int i = n - 1; i >= 0; i--) v = v << 4 | nib[a + i]; return v; }
	int sval(int a, int n) { int v = val(a, n); return (v >> (4 * n - 1) & 1) != 0 ? v - (1 << 4 * n) : v; }
	String text(int a, int n) {
		StringBuilder b = new StringBuilder();
		for (int i = 0; i < n; i++) { int c = val(a + 2 * i, 2); b.append(c >= 32 && c < 127 ? "" + (char) c : String.format("\\x%02X", c)); }
		return b.toString();
	}
	Address at(int a) { return ram.getAddress(a); }
	int num(String name) { return addr.get(name); }

	static void load(String table, TreeMap<Integer, List<String>> to, Map<String, Integer> back) {
		for (String s : table.trim().split("\\s*[;\n]\\s*")) {
			int k = s.indexOf(' ');
			int a = Integer.parseInt(s.substring(0, k), 16);
			to.computeIfAbsent(a, x -> new ArrayList<>()).add(s.substring(k + 1));
			if (back != null) back.put(s.substring(k + 1), a);
		}
	}

	// ------------------------------------------------------------------ instruction lengths and targets
	// kind: s sequential, e ends, c conditional jump, C call, b bad;  yes: a test followed by a 2-nibble branch
	static class Ins { int n, target = -1; char kind = 's'; boolean yes; Ins(int n) { this.n = n; } Ins k(char c) { kind = c; return this; } Ins t(int t) { target = t; return this; } }
	static final Ins BAD = new Ins(1).k('b');
	Ins decode(int a) {
		int n0 = nib[a], n1 = nib[a + 1], x = nib[a + 2], y = nib[a + 3], z = nib[a + 4];
		boolean fy = y < 8 || y == 15;
		Ins r;
		switch (n0) {
			case 0:
				if (n1 == 14) return x < 8 || x == 15 ? new Ins(4) : BAD;
				return new Ins(2).k(n1 <= 3 || n1 == 15 ? 'e' : 's');
			case 1:
				if (n1 <= 2) return (x & 7) <= 4 ? new Ins(3) : BAD;
				if (n1 == 5) return x < 8 && y > 7 ? BAD : new Ins(4);
				switch (n1) { case 9: case 13: return new Ins(4); case 10: case 14: return new Ins(6); case 11: case 15: return new Ins(7); }
				return new Ins(3);
			case 2: return new Ins(2);
			case 3: return new Ins(3 + n1);
			case 4: case 5: { int o = sval(a + 1, 2); r = new Ins(3).k('c'); return o == 0 ? r : r.t(a + 1 + o); }
			case 6: return new Ins(4).k('e').t(a + 1 + sval(a + 1, 3));
			case 7: return new Ins(4).k('C').t(a + 4 + sval(a + 1, 3));
			case 8: break;
			case 9: r = new Ins(3); r.yes = true; return r;
			case 10: case 11: return new Ins(3);
			default: return new Ins(2);
		}
		switch (n1) {
			case 0:
				if (x == 8) {
					switch (y) {
						case 0: case 3: case 13: case 15: return new Ins(4);
						case 1: return z == 0 ? new Ins(5) : BAD;
						case 2: return new Ins(6 + z);
						case 4: case 5: case 8: case 9: return new Ins(5);
						case 12: case 14: return new Ins(4).k('e');
					}
					r = new Ins(5); r.yes = true; return r;
				}
				return x == 12 || x == 13 || x == 15 ? new Ins(4) : new Ins(3);
			case 1:
				if (x <= 7 || x >= 12) return new Ins(3);
				if (x == 8) return fy && (z & 7) <= 3 ? new Ins(6) : BAD;
				if (x == 9) return fy && z <= 3 ? new Ins(5) : BAD;
				if (x == 10) return fy && z <= 2 && (nib[a + 5] & 7) <= 4 ? new Ins(6) : BAD;
				return y >= 2 && y <= 7 ? new Ins(4).k(y <= 3 || y >= 6 ? 'e' : 's') : BAD;
			case 2: case 4: case 5: return new Ins(3);
			case 12: return new Ins(6).k('e').t(a + 2 + sval(a + 2, 4));
			case 13: return new Ins(7).k('e').t(val(a + 2, 5));
			case 14: return new Ins(6).k('C').t(a + 6 + sval(a + 2, 4));
			case 15: return new Ins(7).k('C').t(val(a + 2, 5));
		}
		r = new Ins(3); r.yes = true; return r;
	}
	/** Effect on what is known about the carry: 0 or 1 known value, -1 unknown, 2 unchanged. */
	int carry(int a, Ins i, int len) {
		int x = nib[a], y = nib[a + 1], z = nib[a + 2];
		if (i.yes) return 0;				// the branch was not taken
		if (x == 4) return 0;
		if (x == 5) return 1;
		if (x == 1 && (y >= 6 && y <= 8 || y == 12)) return 0;	// D0=D0+n and the like never wrap in practice
		if (x == 15 && y >= 12 || x == 11 && y >= 8 && z >= 12) return 0;	// A=-A-1 clears the carry
		if (i.kind == 'C' || x == 0 && (y == 12 || y == 13) || x == 8 && y == 0 && z == 9) return -1;
		if (x == 10 && y < 8 || x == 11 && (y < 8 || z >= 8) || x == 12 || x == 14 || x == 15 && y >= 8) return -1;
		return 2;
	}

	// ------------------------------------------------------------------ tracing
	TreeMap<Integer, Integer> insns = new TreeMap<>();		// start -> length
	TreeMap<Integer, Object[]> data = new TreeMap<>();		// start -> {length, comment, reference or null}
	TreeMap<Integer, Integer> skip = new TreeMap<>();		// call -> where execution goes on after its inline data
	Set<Integer> noret = new TreeSet<>(), always = new TreeSet<>(), calls = new TreeSet<>(), starts = new TreeSet<>(), bad = new TreeSet<>();
	TreeMap<Integer, Integer> inside = new TreeMap<>();		// instruction -> target in the middle of another one
	Set<Integer> cut = new TreeSet<>();				// branches land here, so a jump table must end before it
	TreeMap<Integer, Integer> pushed = new TreeMap<>(), returns = new TreeMap<>();	// RSTK=C, return -> known address
	int[] own = new int[END];					// start+1 of the instruction or data that owns a nibble
	Set<Integer> polls, words, finds, jumps, gotos, ids, masks, stops;

	Set<Integer> set(String... n) { Set<Integer> s = new HashSet<>(); for (String x : n) s.add(num(x)); return s; }
	void dat(int a, int n, String c, Integer ref) { dat(a, n, c, ref, null); }
	/** type: how to show it, as Saturn types joined by +, with a length after : for the variable ones
	 *  (hex1+sstring:6+hex2), or struct:NAME for one of the structures below */
	void dat(int a, int n, String c, Integer ref, String type) { data.put(a, new Object[] { n, c, ref, type }); for (int i = 0; i < n; i++) own[a + i] = a + 1; }
	boolean known(int t) { return polls.contains(t) || words.contains(t) || finds.contains(t) || jumps.contains(t) || gotos.contains(t) || ids.contains(t) || masks.contains(t); }

	/** A routine that ends by jumping to one of the table readers hands its caller's inline data to it. */
	int reader(int t) {
		int a = t, cy = -1;
		for (int k = 0; k < 10 && a >= 0 && a < END - 8; k++) {
			if (known(a)) return a;
			Ins i = decode(a);
			if (i.kind == 'e' || i.kind == 'c' && cy == (nib[a] == 4 ? 1 : 0)) { if (i.target < 0) return t; a = i.target; continue; }
			if (i.kind != 's' && i.kind != 'C' || i.yes || nib[a] == 0 && (nib[a + 1] == 6 || nib[a + 1] == 7)) return t;
			int c = carry(a, i, i.n);
			if (c != 2) cy = c;
			a += i.n;
		}
		return t;
	}
	void trace(Collection<Integer> seeds) {
		Deque<int[]> work = new ArrayDeque<>(), tables = new ArrayDeque<>();
		for (int s : seeds) work.push(new int[] { s, -1 });
		while (!(work.isEmpty() && tables.isEmpty()) && !monitor.isCancelled()) {
			if (work.isEmpty()) {		// jump tables last: their length is only bounded by the code around them
				int a = tables.poll()[0], max = END;
				for (int k = 0; k < 16 && a < max && own[a] == 0 && !cut.contains(a); k++, a += 3) {
					int x = a + sval(a, 3);
					if (x < 0 || x >= END) break;
					dat(a, 3, "case P=" + k, x, "srel3");
					if (x == a) continue;
					work.push(new int[] { x, -1 });
					starts.add(x);
					if (x > a) max = Math.min(max, x);
				}
				continue;
			}
			int[] w = work.pop();
			int a = w[0], from = w[1], cy = -1, loaded = -1, top = -1;	// loaded: address in C; top: address put on the return stack
			while (true) {
				if (a < 0 || a >= END - 8) { if (a != END) bad.add(a); break; }
				if (insns.containsKey(a)) break;
				if (own[a] != 0) {
					Object[] d = data.get(own[a] - 1);
					if (d != null && d[1] instanceof String && ((String) d[1]).startsWith("case P=") && !d[1].equals("case P=0")) cut.add(own[a] - 1);
					if (from >= 0) inside.put(from, a);
					break;
				}
				Ins i = decode(a);
				if (i.kind == 'b') { bad.add(a); break; }
				int len = i.n, t = i.target;
				if (i.yes) { int o = sval(a + len, 2); t = o == 0 ? -1 : a + len + o; len += 2; }
				insns.put(a, len);
				for (int k = 0; k < len; k++) own[a + k] = a + 1;
				if (t >= 0 && t < END) work.push(new int[] { t, a });
				if (i.kind == 'c' && cy == (nib[a] == 4 ? 1 : 0)) { always.add(a); break; }
				int c = carry(a, i, len);
				if (c != 2) cy = c;
				int src = a;
				from = a;
				a += len;
				// LC(5) address, RSTK=C puts a place to go on at on the return stack; a return then jumps there
				if (nib[src] == 3) loaded = nib[src + 1] == 4 ? val(src + 2, 5) : -1;
				else if (nib[src] == 0 && nib[src + 1] == 6) {
					top = loaded > 0xFF && loaded < END - 8 ? loaded : -1;
					if (top >= 0) { pushed.put(src, top); work.push(new int[] { top, -1 }); }
				}
				else if (nib[src] == 0 && nib[src + 1] == 7) top = -1;
				else if (nib[src] != 2 && !(nib[src] == 8 && (nib[src + 1] == 4 || nib[src + 1] == 5 || nib[src + 1] == 0 && nib[src + 2] == 8))) loaded = -1;
				if (i.kind == 'e') { if (t < 0 && top >= 0 && nib[src] == 0) returns.put(src, top); break; }
				if (i.kind != 'C') continue;
				calls.add(t);
				int r = reader(t);
				if (polls.contains(r)) { int n = val(a, 2); dat(a, 2, "poll " + pollName.getOrDefault(n, String.format("#%02X", n)), null, "hex2"); a += 2; }
				else if (finds.contains(r) || words.contains(r)) {
					while (val(a, 2) != 0) {
						int v = val(a, 2), k = words.contains(r) && (v == 0xEF || v == 0xB3 || v == 0xB4) ? 6 : 2;
						String s = k == 6 ? String.format("token %s, LEX file %02X, word %02X", token.getOrDefault(v, "?"), val(a + 2, 2), val(a + 4, 2)) : value(v, words.contains(r));
						int x = a + k + sval(a + k, 3);
						dat(a, k, "if " + s, x, k == 6 ? "hex2+hex2+hex2" : "hex2");
						dat(a + k, 3, null, null, "srel3");
						work.push(new int[] { x, -1 });
						starts.add(x);
						a += k + 3;
					}
					dat(a, 2, "end of table; falls out here when nothing matched", null, "hex2");
					a += 2;
				}
				else if (masks.contains(r)) { dat(a, 4, String.format("mask of the cases allowed here: %04X", val(a, 4)), null, "hex4"); a += 4; }
				else if (ids.contains(r)) {
					while (val(a, 3) != 0) { dat(a, 3, String.format("buffer %03X", val(a, 3)), null, "hex3"); a += 3; }
					dat(a, 3, "end of list", null, "hex3");
					a += 3;
				}
				else if (jumps.contains(r)) { tables.add(new int[] { a }); noret.add(src); break; }
				else if (gotos.contains(r)) {
					noret.add(src);
					while (nib[a] == 6 && own[a] == 0) { work.push(new int[] { a, src }); starts.add(a); a += 4; }
					break;
				}
				else if (stops.contains(r)) { noret.add(src); break; }
				if (a != src + len) skip.put(src, a);
			}
		}
	}
	String value(int v, boolean tok) {
		String t = token.get(v), c = v > 32 && v < 127 ? "'" + (char) v + "'" : null;
		return String.format("%02X", v) + (tok ? t == null ? "" : " token " + t : (c == null ? "" : " " + c) + (t == null ? "" : " / token " + t));
	}

	// ------------------------------------------------------------------ the ROM's own tables
	TreeMap<Integer, String> keyword = new TreeMap<>();	// routine -> label
	TreeMap<Integer, String> plate = new TreeMap<>();
	int words71;
	/** The XROM 01 table: 9 nibbles per token as in the main table, text found through the entry. */
	void keywords2() {
		if (!text(TEXT2 + 1, 3).equals("ACS")) return;
		for (int t = 1; t < 0x80; t++) {
			int e = LEX2 + 9 * t, p = TEXT2 + val(e, 3), k = (nib[p] + 1) / 2;
			if (k < 1 || k > 10 || val(p + 1 + 2 * k, 2) != t) continue;
			String w = text(p + 1, k);
			if (!w.matches("[A-Z][A-Z0-9$]*")) continue;
			dat(p, 3 + 2 * k, "\"" + w + "\" XROM 01 token " + String.format("%02X", t), e, "hex1+sstring:" + 2 * k + "+hex2");
			int x = e + 3 + sval(e + 3, 5), ch = nib[e + 8];
			boolean ok = x > 0x2000 && x < LEX2;
			dat(e, 9, String.format("XROM 01 %02X %s", t, w) + (ok ? String.format(" -> %05X", x) : "") + String.format(", type %X", ch), ok ? x : null, "struct:HP71_keyword");
			if (!ok) continue;
			String kind = ch == 15 ? "function" : "statement";
			keyword.putIfAbsent(x, "kw_" + w);
			plate.merge(x, "BASIC " + kind + " " + w + String.format(" (XROM 01 token %02X): execution", t), (m, n) -> m + "\n" + n);
			int d = x - 10 + sval(x - 10, 5), q = x - 5 + sval(x - 5, 5);
			if (ch != 15 && d >= 0x2000 && d < 0x7000 && q >= 0x2000 && q < 0x7000) {
				dat(x - 10, 5, "-> decompile routine of " + w, d, "srel5");
				dat(x - 5, 5, "-> parse routine of " + w, q, "srel5");
				keyword.putIfAbsent(d, "kw_" + w + "_decompile");
				plate.merge(d, w + ": decompile", (m, n) -> m + "\n" + n);
				keyword.putIfAbsent(q, "kw_" + w + "_parse");
				plate.merge(q, w + ": parse", (m, n) -> m + "\n" + n);
			}
			words71++;
		}
	}

	// ------------------------------------------------------------------ HP's unsupported entry points (IDS Vol II)
	TreeMap<Integer, List<String[]>> idsName = new TreeMap<>();	// address -> {name, confidence, status, page, title, evidence}
	File idsFile() {
		ResourceFile f = Application.findDataFileInAnyModule("hp71b/hp71b_cdcc_ids_names.csv");
		if (f == null) f = new ResourceFile(getSourceFile().getParentFile().getParentFile(), "data/hp71b/hp71b_cdcc_ids_names.csv");
		return f.exists() ? f.getFile(false) : null;
	}
	/** One CSV record; quoted fields may hold commas and quotes. */
	static List<String> record(BufferedReader r) throws IOException {
		String line = r.readLine();
		if (line == null) return null;
		List<String> o = new ArrayList<>();
		StringBuilder b = new StringBuilder();
		boolean q = false;
		for (int i = 0; i < line.length(); i++) {
			char c = line.charAt(i);
			if (q) {
				if (c != '"') b.append(c);
				else if (i + 1 < line.length() && line.charAt(i + 1) == '"') { b.append('"'); i++; }
				else q = false;
			}
			else if (c == '"') q = true;
			else if (c == ',') { o.add(b.toString()); b.setLength(0); }
			else if (c != '\uFEFF') b.append(c);
		}
		o.add(b.toString());
		return o;
	}
	void loadIds() throws IOException {
		File f = idsFile();
		if (f == null) { println("WARNING: data/hp71b/hp71b_cdcc_ids_names.csv not found: the IDS names are left out"); return; }
		try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
			List<String> h = record(r);
			int ca = h.indexOf("address"), cn = h.indexOf("name"), cs = h.indexOf("status"), cc = h.indexOf("confidence"), cp = h.indexOf("page"),
				ct = h.indexOf("title"), ce = h.indexOf("evidence");
			for (List<String> x; (x = record(r)) != null;) {
				if (x.size() < h.size() || x.get(ca).isBlank()) continue;
				int a = Integer.parseInt(x.get(ca).trim(), 16);
				idsName.computeIfAbsent(a, k -> new ArrayList<>()).add(new String[] { x.get(cn), x.get(cc), x.get(cs), x.get(cp), x.get(ct), x.get(ce) });
			}
		}
	}
	void namesIds() {
		for (Map.Entry<Integer, List<String[]>> m : idsName.entrySet()) {
			int a = m.getKey();
			StringBuilder c = new StringBuilder();
			for (String[] v : m.getValue()) {
				label(a, v[0], !entry.containsKey(a));
				if (c.length() > 0) c.append("\n");
				c.append(String.format("%s - %s (HP IDS Vol. II, page %s, not supported by HP)\nplaced here by this project, %s: %s", v[0], v[4], v[3], v[1], v[5]));
			}
			plate.merge(a, c.toString(), (x, y) -> y + "\n" + x);
			lst.setComment(at(a), CommentType.PLATE, plate.get(a));
		}
	}
	void keywords() {
		plate.clear();
		words71 = 0;
		int p = TEXT;
		while ((nib[p] & 1) == 1 && val(p, 3) != 0xFF1) {
			int k = (nib[p] + 1) / 2, t = val(p + 1 + 2 * k, 2), e = LEX + 9 * t;
			String w = text(p + 1, k);
			dat(p, 3 + 2 * k, "\"" + w + "\" token " + String.format("%02X", t), e, "hex1+sstring:" + 2 * k + "+hex2");
			if (val(e, 3) == p - TEXT) {
				token.put(t, w);
				int x = e + 3 + sval(e + 3, 5), ch = nib[e + 8];
				if (x > 0 && x < 0x1E500) {
					int d = x - 10 + sval(x - 10, 5), q = x - 5 + sval(x - 5, 5);
					String kind = ch == 15 ? "function" : "statement";
					keyword.putIfAbsent(x, "kw_" + w);
					plate.merge(x, "BASIC " + kind + " " + w + String.format(" (token %02X): execution", t), (m, n) -> m + "\n" + n);
					if (ch != 15 && d >= 0x2000 && d < 0x7000 && q >= 0x2000 && q < 0x7000) {
						dat(x - 10, 5, "-> decompile routine of " + w, d, "srel5");
						dat(x - 5, 5, "-> parse routine of " + w, q, "srel5");
						if (keyword.putIfAbsent(d, "kw_" + w + "_decompile") == null | true) plate.merge(d, w + ": decompile", (m, n) -> m + "\n" + n);
						keyword.putIfAbsent(q, "kw_" + w + "_parse");
						plate.merge(q, w + ": parse", (m, n) -> m + "\n" + n);
					}
					words71++;
				}
			}
			p += 3 + 2 * k;
		}
		dat(p, 3, "end of keyword text", null, "hex3");
		keywords2();
		Set<Integer> shown = new HashSet<>();
		for (int t = 0; LEX + 9 * t + 9 <= TEXT; t++) {
			int e = LEX + 9 * t, x = e + 3 + sval(e + 3, 5);
			boolean in = x > 0 && x < END;
			dat(e, 9, String.format("%02X %s", t, token.getOrDefault(t, "")).trim() + (in ? String.format(" -> %05X", x) : "") + String.format(", type %X", nib[e + 8]), in && x < 0x1E500 ? x : null, "struct:HP71_keyword");
		}
	}
	void messages() {
		int p = MSG, last = -1;
		TreeMap<Integer, int[]> at = new TreeMap<>();
		while (val(p, 2) >= 5 && val(p + 2, 2) > last && val(p, 2) != 0xFF) { last = val(p + 2, 2); at.put(last, new int[] { p, val(p, 2) }); p += val(p, 2); }
		for (int n : at.keySet()) message.put(n, message(at, n, 0));
		for (Map.Entry<Integer, int[]> m : at.entrySet()) dat(m.getValue()[0], m.getValue()[1], String.format("%d: \"%s\"", m.getKey(), message.get(m.getKey())), null,
			m.getValue()[1] > 4 ? "hex2+hex2+nibs:" + (m.getValue()[1] - 4) : "hex2+hex2");
	}
	String message(TreeMap<Integer, int[]> at, int n, int depth) {
		int[] m = at.get(n);
		if (m == null || depth > 4) return "?";
		StringBuilder b = new StringBuilder();
		for (int q = m[0] + 4, e = m[0] + m[1]; q < e;) {
			int c = nib[q++];
			if (c == 12) break;				// end
			if (c == 14) { b.append(message(at, val(q, 2), depth + 1)); q += 2; }	// another message as building block
			else if (c == 15) { b.append("<").append(text(q, 1)).append(">"); q += 2; }	// filled in at run time
			else if (c == 13) b.append("?");
			else { int k = c + 1; if (c == 11) k = nib[q++] + 1; b.append(text(q, k)); q += 2 * k; }
		}
		return b.toString();
	}

	// ------------------------------------------------------------------ building the program
	void memoryMap(byte[] rom) throws Exception {
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) currentProgram.getMemory().removeBlock(b, monitor);
		MemoryBlock b = currentProgram.getMemory().createInitializedBlock("ROM", at(0), new ByteArrayInputStream(rom), rom.length, monitor, false);
		// Flagged writable on purpose: otherwise the decompiler replaces ROM tables by their raw
		// one-nibble-per-byte contents instead of showing the symbol
		b.setPermissions(true, true, true);
		b.setComment("Operating system ROM");
		Object[][] t = { { "CARD_READER", 0x2C000, 0x10, "Card reader" }, { "DISPLAY_IO", 0x2E100, 0x300, "Display drivers: LCD columns, timers, control" },
			{ "RAM_SYS", 0x2F400, 0xC00, "System RAM: interrupt area, pointers, buffers, configuration tables" },
			{ "RAM", 0x30000, 0x8000, "Main RAM where a machine without extra memory has it (position is soft-configured)" } };
		for (Object[] x : t) {
			b = currentProgram.getMemory().createUninitializedBlock((String) x[0], at((Integer) x[1]), (Integer) x[2], false);
			boolean io = (Integer) x[1] < 0x2F000;
			b.setPermissions(true, true, !io);
			b.setVolatile(io);
			b.setComment((String) x[3]);
		}
	}
	Register reg(String n) { return currentProgram.getLanguage().getRegister(n); }
	void label(int a, String n, boolean primary) {
		try {
			Symbol s = currentProgram.getSymbolTable().createLabel(at(a), n, SourceType.IMPORTED);
			if (primary) s.setPrimary();
		}
		catch (Exception e) { println("label " + n + ": " + e.getMessage()); }
	}
	DataType nibs(int n) { return n == 1 ? ByteDataType.dataType : new ArrayDataType(ByteDataType.dataType, n, 1); }

	void disassembleAll() throws Exception {
		Disassembler dis = Disassembler.getDisassembler(currentProgram, monitor, null);
		for (int a : always) currentProgram.getProgramContext().setValue(reg("nact"), at(a), at(a), BigInteger.ONE);
		AddressSet code = new AddressSet();
		for (Map.Entry<Integer, Integer> m : insns.entrySet()) code.add(at(m.getKey()), at(m.getKey() + m.getValue() - 1));
		monitor.initialize(insns.size(), "Disassembling");
		for (int a : insns.keySet()) {
			monitor.increment();
			if (lst.getInstructionAt(at(a)) == null) dis.disassemble(at(a), code, true);
		}
		decimal(dis, code);
	}
	/** A routine whose callers are all in decimal mode runs in decimal mode itself. */
	void decimal(Disassembler dis, AddressSet code) throws Exception {
		Register dec = reg("decm");
		for (int pass = 0; pass < 6; pass++) {
			Map<Address, int[]> votes = new TreeMap<>();
			for (int a : insns.keySet()) {
				Instruction i = lst.getInstructionAt(at(a));
				if (i == null) continue;
				BigInteger v = i.getValue(dec, false);
				int d = v != null && v.intValue() != 0 ? 1 : 0;
				Address ft = i.getFallThrough();
				if (ft != null && (nib[a] != 0 || nib[a + 1] != 4 && nib[a + 1] != 5)) votes.computeIfAbsent(ft, x -> new int[2])[d]++;
				for (Address t : i.getFlows()) votes.computeIfAbsent(t, x -> new int[2])[d]++;
			}
			int n = 0;
			for (Map.Entry<Address, int[]> m : votes.entrySet()) {
				if (m.getValue()[0] > 0 || m.getValue()[1] == 0) continue;
				Instruction i = lst.getInstructionAt(m.getKey());
				BigInteger v = i == null ? null : i.getValue(dec, false);
				if (i == null || v != null && v.intValue() != 0 || !code.contains(i.getAddress())) continue;
				// redo the straight-line run from here up to the next mode change
				Address s = i.getAddress(), e = s;
				for (Instruction j = i; j != null; j = j.getFallThrough() == null ? null : lst.getInstructionAt(j.getFallThrough())) {
					e = j.getMaxAddress();
					if (j.getMnemonicString().equals("SETHEX") || j.getMnemonicString().equals("SETDEC")) break;
				}
				lst.clearCodeUnits(s, e, false);
				currentProgram.getProgramContext().setValue(dec, s, e, BigInteger.ONE);
				dis.disassemble(s, new AddressSet(s, e), true);
				n++;
			}
			decFixed += n;
			if (n == 0) break;
		}
	}
	int decFixed;
	void makeData() throws Exception {
		for (Map.Entry<Integer, Object[]> m : data.entrySet()) {
			int a = m.getKey(), n = (Integer) m.getValue()[0];
			try { if (!typed(a, n, (String) m.getValue()[3])) lst.createData(at(a), nibs(n)); } catch (Exception e) { failed++; continue; }
			if (m.getValue()[1] != null) lst.setComment(at(a), CommentType.EOL, (String) m.getValue()[1]);
			Integer r = (Integer) m.getValue()[2];
			if (r != null) rm.addMemoryReference(at(a), at(r), RefType.DATA, SourceType.ANALYSIS, 0);
		}
	}
	int failed, typedData;

	// ------------------------------------------------------------------ Saturn data types (lib/Saturn.jar)
	Map<String, DataType> sat = new HashMap<>();
	DataType st(String name) {
		return sat.computeIfAbsent(name, k -> BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, k));
	}
	Map<String, DataType> structs = new HashMap<>();
	/** HP71_keyword: one entry of a BASIC keyword table (9 nibbles). */
	DataType struct(String name) {
		return structs.computeIfAbsent(name, k -> {
			if (!k.equals("HP71_keyword") || st("hex3") == null || st("srel5") == null) return null;
			StructureDataType d = new StructureDataType(new CategoryPath("/HP71"), k, 0, currentProgram.getDataTypeManager());
			d.add(st("hex3"), 3, "text", "offset of the keyword's text in the keyword text table");
			d.add(st("srel5"), 5, "execute", "execution routine, relative to this field");
			d.add(st("hex1"), 1, "type", "keyword type: F function, others statement kinds");
			d.setDescription("HP-71B BASIC keyword table entry");
			return currentProgram.getDataTypeManager().addDataType(d, DataTypeConflictHandler.REPLACE_HANDLER);
		});
	}
	/** Creates the data at a with the Saturn types the type string names; false if they are not installed. */
	boolean typed(int a, int n, String type) throws Exception {
		if (type == null) {
			if (st("nibs") == null) return false;
			if (n <= 16 && st("hex" + n) != null) lst.createData(at(a), st("hex" + n)); else lst.createData(at(a), st("nibs"), n);
			typedData++;
			return true;
		}
		List<Object[]> parts = new ArrayList<>();
		int len = 0;
		for (String p : type.split("\\+")) {
			String[] q = p.split(":");
			DataType t = q[0].equals("struct") ? struct(q[1]) : st(q[0]);
			if (t == null) return false;
			int k = t.getLength() > 0 ? t.getLength() : Integer.parseInt(q[1]);
			parts.add(new Object[] { t, k });
			len += k;
		}
		if (len != n) return false;
		int o = a;
		for (Object[] p : parts) {
			DataType t = (DataType) p[0];
			if (t.getLength() > 0) lst.createData(at(o), t); else lst.createData(at(o), t, (Integer) p[1]);
			o += (Integer) p[1];
		}
		typedData++;
		return true;
	}

	/** FNRTN1-FNRTN4 push a function's result on the math stack: with D1 typed as a pointer to 16-digit reals,
	 *  D1 - 1 reads as one real. The functions themselves leave D1 to these and to POP1N and its relatives,
	 *  which step into the middle of stack items, so only these four are typed. */
	int mathStack() throws Exception {
		DataType r = st("sreal");
		if (r == null) return 0;
		DataType p = currentProgram.getDataTypeManager().resolve(new PointerDataType(r, 4, currentProgram.getDataTypeManager()), DataTypeConflictHandler.DEFAULT_HANDLER);
		int n = 0;
		for (String name : new String[] { "FNRTN1", "FNRTN2", "FNRTN3", "FNRTN4" }) {
			Integer a = addr.get(name);
			Function f = a == null ? null : currentProgram.getFunctionManager().getFunctionAt(at(a));
			if (f == null) continue;
			boolean have = false;
			for (Variable v : f.getLocalVariables()) if (v.isRegisterVariable() && v.getRegister() == reg("D1")) have = true;
			if (have) continue;
			f.addLocalVariable(new LocalVariableImpl("D1", 0, p, reg("D1"), currentProgram), SourceType.ANALYSIS);
			n++;
		}
		return n;
	}

	void names() throws Exception {
		for (Map.Entry<Integer, List<String>> m : ramName.entrySet()) for (String s : m.getValue()) label(m.getKey(), s, s.equals(m.getValue().get(0)));
		for (Map.Entry<Integer, List<String>> m : entry.entrySet()) for (String s : m.getValue()) label(m.getKey(), s, s.equals(m.getValue().get(0)));
		for (Map.Entry<Integer, String> m : keyword.entrySet()) label(m.getKey(), m.getValue(), !entry.containsKey(m.getKey()));
		for (Map.Entry<Integer, String> m : plate.entrySet()) lst.setComment(at(m.getKey()), CommentType.PLATE, m.getValue());
		label(LEX, "LEXTBL", true);
		if (text(TEXT2 + 1, 3).equals("ACS") && !keyword.isEmpty()) {
			label(LEX2, "XLEXTBL", true);
			lst.setComment(at(LEX2), CommentType.PLATE, "BASIC keyword table of the mainframe's XROM 01 (RENAME, POKE, CAT$ ...), 9 nibbles per token:\ntext offset from XLEXTBL text (3), execution address relative to this field (5), type (1)");
		}
		label(MSG, "MSGTBL", true);
		lst.setComment(at(LEX), CommentType.PLATE, "BASIC keyword table, 9 nibbles per token: text offset into LXTXTT (3),\nexecution address relative to this field (5), type (1)");
		lst.setComment(at(TEXT), CommentType.PLATE, "BASIC keyword text: 2n-1 (1), n characters, token (2)");
		lst.setComment(at(MSG), CommentType.PLATE, "System messages: length (2), number (2), text in coded pieces");
		for (Map.Entry<Integer, Integer> m : inside.entrySet())
			lst.setComment(at(m.getKey()), CommentType.EOL, String.format("goes on at %05X, inside the instruction at %05X (overlapping code)", m.getValue(), own[m.getValue()] - 1));
	}

	/** Addresses put on the return stack: say so, and name the unnamed ones after the routine they continue. */
	void continuations() {
		for (Map.Entry<Integer, Integer> m : pushed.entrySet()) {
			int a = m.getKey(), t = m.getValue();
			lst.setComment(at(a), CommentType.EOL, String.format("return to %05X", t));
			rm.addMemoryReference(at(a), at(t), RefType.DATA, SourceType.ANALYSIS, Reference.MNEMONIC);
			Integer e = entry.floorKey(a);
			if (e != null && a - e < 0x20 && !entry.containsKey(t) && !keyword.containsKey(t) && currentProgram.getSymbolTable().getSymbol(entry.get(e).get(0) + "_cont", at(t), null) == null) label(t, entry.get(e).get(0) + "_cont", true);
		}
	}

	/** LC(n) before a jump to an error exit: show the message. */
	int errors() {
		Set<Integer> exits = new HashSet<>();
		for (String s : ERRORS) exits.add(num(s));
		int n = 0;
		for (int a : insns.keySet()) {
			Ins i = decode(a);
			if (i.target < 0 || i.yes) continue;
			int t = i.target;
			for (int k = 0; k < 3 && !exits.contains(t) && t < END - 8; k++) { Ins j = decode(t); if (j.kind != 'e' || j.target < 0) break; t = j.target; }
			Integer p = insns.lowerKey(a);
			if (!exits.contains(t) || p == null || p + insns.get(p) != a || nib[p] != 3) continue;
			int w = nib[p + 1] + 1, v = val(p + 2, Math.min(w, 4));
			if (w < 2 || v > 0xFF || !message.containsKey(v)) continue;
			lst.setComment(at(p), CommentType.EOL, "error " + v + ": " + message.get(v));
			n++;
		}
		return n;
	}

	/** Follows D0/D1 through loads and D0=D0+n: references to RAM, I/O and tables, and the size they are accessed with. */
	int pointers() throws Exception {
		TreeMap<Integer, TreeMap<Integer, Integer>> sizes = new TreeMap<>();
		int refs = 0, expect = -1;
		int[] p = { -1, -1 };
		for (int a : insns.keySet()) {
			Instruction i = lst.getInstructionAt(at(a));
			if (i == null) { expect = -1; continue; }
			if (a != expect || i.getReferenceIteratorTo().hasNext()) p[0] = p[1] = -1;
			expect = i.hasFallthrough() ? a + insns.get(a) : -1;
			String m = i.getMnemonicString();
			if (i.getFlowType().isCall()) { p[0] = p[1] = -1; continue; }
			if (m.matches("L[CA]\\(5\\)")) {
				int v = val(a + (m.charAt(1) == 'C' ? 2 : 5), 5);
				if (ramName.containsKey(v) || v > 0xFF && (entry.containsKey(v) || insns.containsKey(v) && v % 0x100 != 0)) { rm.addMemoryReference(at(a), at(v), RefType.DATA, SourceType.ANALYSIS, 0); refs++; }
				continue;
			}
			for (int r = 0; r < 2; r++) {
				String d = "D" + r;
				if (m.startsWith(d + "=(")) {
					int k = m.charAt(4) - '0', v = val(a + 2, k);
					// a lone (4) load means system RAM, whose addresses all start with 2
					p[r] = k == 5 ? v : k == 4 ? (p[r] >= 0 ? p[r] & 0xF0000 : 0x20000) | v : p[r] >= 0 ? p[r] & 0xFFF00 | v : -1;
					if (p[r] > 0xFF && currentProgram.getMemory().contains(at(p[r]))) { rm.addMemoryReference(at(a), at(p[r]), RefType.DATA, SourceType.ANALYSIS, 0); refs++; }
				}
				else if (m.equals(d + "=" + d + "+") || m.equals(d + "=" + d + "-")) { if (p[r] >= 0) p[r] += (nib[a + 2] + 1) * (m.endsWith("+") ? 1 : -1); }
				else if (m.contains("DAT" + r)) {
					if (p[r] < 0x2C000 || !currentProgram.getMemory().contains(at(p[r]))) continue;
					int n = size(i.getDefaultOperandRepresentation(0));
					if (n > 0) sizes.computeIfAbsent(p[r], x -> new TreeMap<>()).merge(n, 1, Integer::sum);
					rm.addMemoryReference(at(a), at(p[r]), m.startsWith("DAT") ? RefType.WRITE : RefType.READ, SourceType.ANALYSIS, Reference.MNEMONIC);
					refs++;
				}
				else if (m.startsWith(d) || m.contains(d + "EX") || m.contains(d + "XS")) p[r] = -1;
			}
		}
		// the size most often used, cut off at the next known location
		TreeSet<Integer> places = new TreeSet<>(ramName.keySet());
		places.addAll(sizes.keySet());
		for (int v : places) {
			int n = 0, votes = 0;
			if (sizes.containsKey(v)) for (Map.Entry<Integer, Integer> k : sizes.get(v).entrySet()) if (k.getValue() >= votes) { votes = k.getValue(); n = k.getKey(); }
			Integer nx = places.higher(v);
			if (n == 0 && nx != null && nx - v == 5) n = 5;
			if (nx != null && v + n > nx) n = nx - v;
			if (n > 0) try {
				DataType h = st("hex" + n);
				if (h != null) lst.createData(at(v), h);
				else if (st("nibs") != null) lst.createData(at(v), st("nibs"), n);
				else lst.createData(at(v), n <= 8 ? Undefined.getUndefinedDataType(n) : nibs(n));
			} catch (Exception e) { failed++; }
			if (!ramName.containsKey(v)) {
				Integer b = ramName.floorKey(v);
				if (b != null && v - b < 0x100) label(v, String.format("%s+%Xh", ramName.get(b).get(0), v - b), true);
			}
		}
		return refs;
	}
	int size(String f) {
		switch (f) { case "A": return 5; case "B": return 2; case "X": return 3; case "XS": case "S": case "P": return 1; case "M": return 12; case "W": return 16; case "WP": return 0; }
		try { return Integer.parseInt(f); } catch (NumberFormatException e) { return 0; }
	}

	void flow(Set<Integer> functions) throws Exception {
		for (int a : skip.keySet()) { Instruction i = lst.getInstructionAt(at(a)); if (i != null) i.setFallThrough(at(skip.get(a))); }
		for (int a : noret) { Instruction i = lst.getInstructionAt(at(a)); if (i != null) i.setFlowOverride(FlowOverride.CALL_RETURN); }
		// a return to an address just put on the return stack is a tail call as well
		for (Map.Entry<Integer, Integer> m : returns.entrySet()) {
			Instruction i = lst.getInstructionAt(at(m.getKey()));
			if (i == null) continue;
			i.setFlowOverride(FlowOverride.CALL_RETURN);
			rm.addMemoryReference(at(m.getKey()), at(m.getValue()), RefType.COMPUTED_CALL, SourceType.ANALYSIS, Reference.MNEMONIC);
		}
		// GOLONG/GOVLNG to another routine is a tail call
		for (int a : insns.keySet()) {
			Ins k = decode(a);
			if (nib[a] != 8 || k.kind != 'e' || !functions.contains(k.target)) continue;
			Instruction i = lst.getInstructionAt(at(a));
			if (i != null) { i.setFlowOverride(FlowOverride.CALL_RETURN); tails++; }
		}
	}
	int tails;

	Function function(int a) {
		FunctionManager fm = currentProgram.getFunctionManager();
		if (lst.getInstructionAt(at(a)) == null) return null;
		Function f = fm.getFunctionAt(at(a));
		if (f == null) { new CreateFunctionCmd(at(a)).applyTo(currentProgram, monitor); f = fm.getFunctionAt(at(a)); }
		if (f == null) failed++;
		return f;
	}

	byte[] imported() throws Exception {
		MemoryBlock b = currentProgram.getMemory().getBlock(toAddr(0));
		if (b == null || !b.isInitialized()) throw new Exception("No ROM at address 0: import the dump as Raw Binary at base address 0");
		byte[] raw = new byte[(int) b.getSize()];
		b.getBytes(b.getStart(), raw);
		return raw;
	}
	/** 64 KB packed in either nibble order, or already one nibble per byte; null if it is not an HP-71B ROM. */
	byte[] expand(byte[] raw) {
		for (int mode = 0; mode < 3; mode++) {
			byte[] o;
			if (mode == 2) { o = raw.clone(); for (byte x : raw) if ((x & 0xF0) != 0) return null; }
			else {
				o = new byte[raw.length * 2];
				for (int i = 0; i < raw.length; i++) { o[2 * i + mode] = (byte) (raw[i] & 15); o[2 * i + 1 - mode] = (byte) (raw[i] >> 4 & 15); }
			}
			if (o.length < END) continue;
			nib = o;
			if (text(TEXT + 1, 3).equals("ABS") || text(num("R1REV"), 1).matches("[A-Z]") && text(num("R2REV"), 1).matches("[A-Z]") && text(num("R3REV"), 1).matches("[A-Z]") && text(num("R4REV"), 1).matches("[A-Z]")) return Arrays.copyOf(o, END);
		}
		return null;
	}

	/** Everything at a fixed place that is not code. */
	void fixed(boolean tables) {
		for (String[] s : new String[][] { { "CMDPR\"", "command line prompt sequence" }, { "RCURON", "turn on the replace cursor" } }) {
			int a = num(s[0]), n = 0;
			while (n < 20 && val(a + 2 * n, 2) != 0xFF) n++;
			dat(a, 2 * n + 2, s[1] + ": \"" + text(a, n) + "\"", null, (n > 0 ? "sstring:" + 2 * n + "+" : "") + "hex2");
		}
		for (String s : new String[] { "R1REV", "R2REV", "R3REV", "R4REV" }) dat(num(s), 2, "revision letter '" + text(num(s), 1) + "'", null, "satchar");
		if (tables) { keywords(); messages(); }
	}

	@Override
	public void run() throws Exception {
		if (currentProgram == null || !currentProgram.getLanguage().getProcessor().toString().equals("Saturn")) {
			popup("Import the ROM first: Raw Binary, language Saturn:LE:32:HP48");
			return;
		}
		if (currentProgram.getMemory().getBlock("RAM_SYS") != null) { popup("This program has already been set up."); return; }
		ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
		lst = currentProgram.getListing();
		rm = currentProgram.getReferenceManager();
		load(ENTRIES, entry, addr);
		load(RAM, ramName, null);
		TreeMap<Integer, List<String>> t = new TreeMap<>();
		load(POLLNUM, t, null);
		for (int k : t.keySet()) pollName.put(k, String.join(" / ", t.get(k)));
		t.clear();
		load(TOKENS, t, null);
		for (int k : t.keySet()) token.put(k, t.get(k).get(0));

		nib = expand(imported());
		if (nib == null) { popup("This does not look like the 64 KB HP-71B operating system ROM."); return; }
		String rev = text(num("R1REV"), 1) + text(num("R2REV"), 1) + text(num("R3REV"), 1) + text(num("R4REV"), 1);
		println("HP-71B ROM, revision letters " + rev);
		boolean tables = rev.equals("CDCC");
		if (tables) loadIds();
		if (!tables) println("WARNING: only CDCC is tested. The supported entry points hold for every revision; keyword and message names are left out.");

		polls = set("POLL", "FPOLL", "POLLD+");
		words = set("WRDSCN", "WRDSC+");
		finds = set("FINDA", "FINDD0");
		jumps = set("TBLJMP", "TBLJMC");
		gotos = set("HASH1");
		masks = set("CkLoop", "CkLpNC");
		ids = tables ? Set.of(0x0F156) : Set.of();
		stops = set(NORETURN.toArray(new String[0]));
		List<Integer> seeds = new ArrayList<>();
		for (Map.Entry<Integer, List<String>> m : entry.entrySet()) if (!DATA.contains(m.getValue().get(0))) seeds.add(m.getKey());
		Collections.reverse(seeds);
		fixed(tables);
		seeds.addAll(keyword.keySet());
		seeds.addAll(idsName.keySet());
		trace(seeds);
		for (int pass = 0, n = 0; pass < 5 && cut.size() > n; pass++) {	// again, with the jump tables cut where code was found
			n = cut.size();
			for (Collection<Integer> c : List.of(insns.keySet(), data.keySet(), skip.keySet(), noret, always, calls, starts, bad, inside.keySet(), pushed.keySet(), returns.keySet())) c.clear();
			Arrays.fill(own, 0);
			fixed(tables);
			trace(seeds);
		}

		memoryMap(nib);
		disassembleAll();
		makeData();
		names();
		namesIds();
		continuations();
		int err = errors(), refs = pointers();
		TreeSet<Integer> fn = new TreeSet<>();
		for (int s : seeds) fn.add(s);
		for (int s : calls) if (insns.containsKey(s)) fn.add(s);
		for (int s : pushed.values()) if (insns.containsKey(s)) fn.add(s);
		flow(fn);
		monitor.initialize(fn.size(), "Creating functions");
		for (int a : fn) { monitor.increment(); function(a); }
		// what is only reached through a table gets a function of its own, or it could not be decompiled
		for (int a : starts) if (insns.containsKey(a) && currentProgram.getFunctionManager().getFunctionContaining(at(a)) == null) function(a);
		for (int a : insns.keySet()) if (lst.getInstructionAt(at(a)) != null && currentProgram.getFunctionManager().getFunctionContaining(at(a)) == null) function(a);
		int tagged = 0;
		for (int a : entry.keySet()) { Function f = currentProgram.getFunctionManager().getFunctionAt(at(a)); if (f != null) { f.addTag("supported"); tagged++; } }
		int idsTagged = 0;
		for (Map.Entry<Integer, List<String[]>> m : idsName.entrySet()) {
			Function f = function(m.getKey());
			if (f == null) continue;
			f.addTag("IDS");
			f.addTag("IDS: " + m.getValue().get(0)[1]);
			idsTagged++;
		}

		int typedD1 = mathStack();
		if (typedD1 > 0) println("Math stack: D1 typed sreal * in " + typedD1 + " routines (FNRTN1-FNRTN4)");

		// Everything these would look for is already known, and they guess wrong on nibble-spread memory
		Map<String, String> have = getCurrentAnalysisOptionsAndValues(currentProgram);
		for (String o : new String[] { "Non-Returning Functions - Discovered", "Non-Returning Functions - Known", "Create Address Tables",
			"Subroutine References", "Shared Return Calls", "ASCII Strings", "Embedded Media", "Data Reference", "Reference", "Stack", "Function ID",
			"Function Start Search", "Aggressive Instruction Finder", "Decompiler Parameter ID", "Demangler GNU", "Apply Data Archives",
			"Call Convention ID", "Basic Constant Reference Analyzer", "Scalar Operand References" })
			if (have.containsKey(o)) setAnalysisOption(currentProgram, o, "false");

		int covered = 0;
		for (int x : own) if (x != 0) covered++;
		println(String.format("Names: %d ROM entry points, %d BASIC keywords (%d routines), %d RAM and I/O locations", addr.size(), words71, keyword.size(), ramName.values().stream().mapToInt(List::size).sum()));
		if (tables) println(String.format("IDS Vol. II: %d unsupported entry points placed at %d addresses, %d functions tagged IDS", idsName.values().stream().mapToInt(List::size).sum(), idsName.size(), idsTagged));
		println(String.format("%d instructions, %d data items, %d%% of the ROM accounted for", insns.size(), data.size(), 100 * covered / END));
		if (st("saddr") != null) println(String.format("Data types: %d data items typed (keyword entries as HP71_keyword, relative addresses srel3/srel5, hex, sstring, satchar, nibs)", typedData));
		else println("WARNING: the Saturn data types (lib/Saturn.jar) are not installed: data stays as plain nibbles");
		println(String.format("%d functions (%d tagged supported), %d references, %d error messages, %d tail calls, %d decimal-mode runs corrected", currentProgram.getFunctionManager().getFunctionCount(), tagged, refs, err, tails, decFixed));
		if (failed + bad.size() > 0) println(failed + " items could not be created; " + bad.size() + " traces stopped at invalid code " + bad.stream().map(Integer::toHexString).toList());
		if (tables) {
			try { runScript("HP71LabelInferred.java"); }
			catch (Exception e) { println("Inferred names skipped: " + e); }
		}
	}
}
