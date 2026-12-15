/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.opinion;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * Loader for PDP-11 UNIX a.out executables in the 16-bit format used by 6th and 7th Edition
 * UNIX and 2.x BSD before 2.11 (magic 0407, 0410, 0411).
 * <p>
 * The header is eight little-endian 16-bit words:
 * a_magic, a_text, a_data, a_bss, a_syms, a_entry, a_unused, a_flag.
 * Text follows the 16-byte header, then data, then relocation (absent if a_flag != 0),
 * then the symbol table (12-byte nlist entries: char n_name[8]; int n_type; int n_value).
 * <p>
 * Text is mapped at address 0 so absolute addresses in the instruction stream are correct.
 * For separate I&amp;D executables (0411) data and bss are also addressed from 0, in their
 * own D-space; they are loaded into an overlay block named {@value #DSPACE_BLOCK}.
 * <p>
 * Requires the PDP11 processor module (language {@value #LANGUAGE_ID}); if it is not
 * installed this loader offers nothing.
 */
public class Pdp11AoutLoader extends AbstractProgramWrapperLoader {

	public final static String PDP11_AOUT_NAME = "PDP-11 UNIX a.out (V6/V7/2BSD)";

	static final String LANGUAGE_ID = "PDP11:LE:16:default";
	static final String COMPILER_SPEC_ID = "default";
	static final String DSPACE_BLOCK = "DSPACE";

	static final int HEADER_SIZE = 16;
	static final int NLIST_SIZE = 12;

	static final int OMAGIC = 0407; // impure: data follows text
	static final int NMAGIC = 0410; // pure: data at next 8K boundary
	static final int IMAGIC = 0411; // separate I&D: data at 0 in D-space

	/** Largest amount of trailing junk accepted after the symbol table (tape/disk padding). */
	static final int MAX_TRAILING = 1024;

	// nlist n_type values
	static final int N_UNDF = 0;
	static final int N_ABS = 01;
	static final int N_TEXT = 02;
	static final int N_DATA = 03;
	static final int N_BSS = 04;
	static final int N_TYPE = 037;
	static final int N_EXT = 040;

	/** Parsed 16-bit a.out header. */
	static class Header {
		int magic, text, data, bss, syms, entry, flag;

		static Header read(ByteProvider provider) throws IOException {
			if (provider.length() < HEADER_SIZE) {
				return null;
			}
			BinaryReader r = new BinaryReader(provider, true);
			Header h = new Header();
			h.magic = r.readUnsignedShort(0);
			h.text = r.readUnsignedShort(2);
			h.data = r.readUnsignedShort(4);
			h.bss = r.readUnsignedShort(6);
			h.syms = r.readUnsignedShort(8);
			h.entry = r.readUnsignedShort(10);
			h.flag = r.readUnsignedShort(14);
			return h;
		}

		long relocSize() {
			return flag != 0 ? 0 : (long) text + data;
		}

		long textOffset() {
			return HEADER_SIZE;
		}

		long dataOffset() {
			return HEADER_SIZE + (long) text;
		}

		long symOffset() {
			return HEADER_SIZE + (long) text + data + relocSize();
		}

		/** Address of data in its space: after text, at the next 8K page, or 0 in D-space. */
		long dataAddr() {
			switch (magic) {
				case NMAGIC:
					return (text + 017777L) & ~017777L;
				case IMAGIC:
					return 0;
				default:
					return text;
			}
		}

		boolean isValid(long fileLength) {
			if (magic != OMAGIC && magic != NMAGIC && magic != IMAGIC) {
				return false;
			}
			if ((text & 1) != 0 || (data & 1) != 0 || (bss & 1) != 0 || (entry & 1) != 0) {
				return false;
			}
			if (syms % NLIST_SIZE != 0) {
				return false;
			}
			if (text > 0 && entry >= text) {
				return false;
			}
			long expected = symOffset() + syms;
			if (dataAddr() + data + bss > 0x10000L) {
				return false;
			}
			return fileLength >= expected && fileLength - expected <= MAX_TRAILING;
		}
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();
		Header h = Header.read(provider);
		if (h == null || !h.isValid(provider.length())) {
			return loadSpecs;
		}
		try {
			getLanguageService().getLanguageDescription(new LanguageID(LANGUAGE_ID));
		}
		catch (LanguageNotFoundException e) {
			return loadSpecs; // PDP11 processor module not installed
		}
		loadSpecs.add(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair(LANGUAGE_ID, COMPILER_SPEC_ID), true));
		return loadSpecs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		MessageLog log = settings.log();
		TaskMonitor monitor = settings.monitor();
		Header h = Header.read(provider);

		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);
		AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
		AddressSpace dspace = ram;

		try {
			MemoryBlockUtils.createInitializedBlock(program, true, "_aoutHeader",
				AddressSpace.OTHER_SPACE.getMinAddress(), fileBytes, 0, HEADER_SIZE, null, null,
				false, false, false, log);

			if (h.text > 0) {
				MemoryBlockUtils.createInitializedBlock(program, false, ".text", ram.getAddress(0),
					fileBytes, h.textOffset(), h.text, null, null, true, h.magic == OMAGIC, true,
					log);
			}

			if (h.magic == IMAGIC) {
				// D-space is a separate 64K space starting at 0; data and bss share one overlay
				int len = h.data + h.bss;
				if (len > 0) {
					byte[] buf = new byte[len];
					System.arraycopy(provider.readBytes(h.dataOffset(), h.data), 0, buf, 0,
						h.data);
					MemoryBlock block = MemoryBlockUtils.createInitializedBlock(program, true,
						DSPACE_BLOCK, ram.getAddress(0), new ByteArrayInputStream(buf), len,
						"PDP-11 separate I&D data space (data then bss)", null, true, true,
						false, log, monitor);
					if (block != null) {
						dspace = block.getStart().getAddressSpace();
					}
				}
			}
			else {
				long dataAddr = h.dataAddr();
				if (h.data > 0) {
					MemoryBlockUtils.createInitializedBlock(program, false, ".data",
						ram.getAddress(dataAddr), fileBytes, h.dataOffset(), h.data, null, null,
						true, true, false, log);
				}
				if (h.bss > 0) {
					MemoryBlockUtils.createUninitializedBlock(program, false, ".bss",
						ram.getAddress(dataAddr + h.data), h.bss, null, null, true, true, false,
						log);
				}
			}
		}
		catch (AddressOverflowException e) {
			throw new IOException(e);
		}

		loadSymbols(program, provider, h, ram, dspace, log, monitor);
		markEntry(program, ram.getAddress(h.entry), log);
	}

	private void loadSymbols(Program program, ByteProvider provider, Header h, AddressSpace ram,
			AddressSpace dspace, MessageLog log, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (h.syms == 0) {
			return;
		}
		SymbolTable symbolTable = program.getSymbolTable();
		FunctionManager functionManager = program.getFunctionManager();
		BinaryReader r = new BinaryReader(provider, true);
		long dataBase = h.magic == IMAGIC ? 0 : h.dataAddr();

		int count = h.syms / NLIST_SIZE;
		monitor.initialize(count, "Loading PDP-11 symbols...");
		for (int i = 0; i < count; i++) {
			monitor.increment();
			long off = h.symOffset() + (long) i * NLIST_SIZE;
			String name = decodeName(provider.readBytes(off, 8));
			int type = r.readUnsignedShort(off + 8);
			int value = r.readUnsignedShort(off + 10);
			if (name.isEmpty()) {
				continue;
			}

			Address addr;
			boolean isText = false;
			switch (type & N_TYPE) {
				case N_TEXT:
					addr = ram.getAddress(value);
					isText = true;
					break;
				case N_DATA:
				case N_BSS:
					// n_value is a full address; for 0407/0410 it already includes dataBase
					addr = (h.magic == IMAGIC ? dspace : ram).getAddress(value);
					break;
				default:
					continue; // N_UNDF, N_ABS, N_REG, N_FN: no location in this image
			}
			if (program.getMemory().getBlock(addr) == null) {
				log.appendMsg(String.format("Symbol %s at %s is outside the image (data base %o)",
					name, addr, dataBase));
				continue;
			}

			try {
				boolean isExt = (type & N_EXT) != 0;
				if (isText && isExt) {
					try {
						functionManager.createFunction(name, addr, new AddressSet(addr),
							SourceType.IMPORTED);
					}
					catch (OverlappingFunctionException e) {
						symbolTable.createLabel(addr, name, SourceType.IMPORTED);
					}
					symbolTable.addExternalEntryPoint(addr);
				}
				else {
					Symbol label = symbolTable.createLabel(addr, name, SourceType.IMPORTED);
					if (isExt) {
						label.setPrimary();
					}
				}
			}
			catch (InvalidInputException e) {
				log.appendMsg("Bad symbol name '" + name + "': " + e.getMessage());
			}
		}
	}

	private void markEntry(Program program, Address entry, MessageLog log) {
		if (program.getMemory().getBlock(entry) == null) {
			return;
		}
		SymbolTable symbolTable = program.getSymbolTable();
		try {
			if (symbolTable.getPrimarySymbol(entry) == null) {
				symbolTable.createLabel(entry, "entry", SourceType.IMPORTED);
			}
			if (program.getFunctionManager().getFunctionAt(entry) == null) {
				program.getFunctionManager()
						.createFunction(null, entry, new AddressSet(entry), SourceType.IMPORTED);
			}
		}
		catch (InvalidInputException | OverlappingFunctionException e) {
			log.appendMsg("Could not mark entry point " + entry + ": " + e.getMessage());
		}
		symbolTable.addExternalEntryPoint(entry);
	}

	static String decodeName(byte[] raw) {
		int len = 0;
		while (len < raw.length && raw[len] != 0) {
			len++;
		}
		return new String(raw, 0, len, StandardCharsets.ISO_8859_1).trim();
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public int getTierPriority() {
		return 50;
	}

	@Override
	public String getName() {
		return PDP11_AOUT_NAME;
	}
}
